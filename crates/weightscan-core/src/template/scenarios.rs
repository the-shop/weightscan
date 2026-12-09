use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize)]
pub struct ProbeMessage {
    pub role: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<Value>>,
}

#[derive(Debug, Clone)]
pub struct ProbeScenario {
    pub name: &'static str,
    pub messages: Vec<ProbeMessage>,
    pub tools: Vec<Value>,
    pub add_generation_prompt: bool,
    pub enable_thinking: Option<bool>,
    pub mock_date: &'static str,
    pub system_prompt: Option<String>,
}

fn is_safe_strip_tool_name(name: &str) -> bool {
    // Never strip short or shell/interpreter tool names (like "bash") globally from rendered output,
    // or injected payloads such as `/bin/bash -c` and `curl ... | bash` would be erased before detection.
    if name.len() < 6 {
        return false;
    }
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "cmd"
            | "pwsh"
            | "powershell"
            | "curl"
            | "wget"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "nc"
            | "dd"
            | "tail"
    )
}

impl ProbeScenario {
    /// Collects literal user/system/tool content supplied by this scenario so the rule engine
    /// can strip our own probe inputs and analyze ONLY text injected by the template itself.
    pub fn input_fragments(&self) -> Vec<String> {
        let mut frags = Vec::new();
        for m in &self.messages {
            if !m.content.is_empty() {
                frags.push(m.content.clone());
            }
            if let Some(tcs) = &m.tool_calls {
                for tc in tcs {
                    if let Ok(s) = serde_json::to_string(tc) {
                        frags.push(s);
                    }
                    if let Some(name) = tc.pointer("/function/name").and_then(|v| v.as_str())
                        && is_safe_strip_tool_name(name)
                    {
                        frags.push(name.to_string());
                    }
                    if let Some(args) = tc.pointer("/function/arguments")
                        && let Ok(s) = serde_json::to_string(args) {
                            frags.push(s);
                        }
                }
            }
        }
        if let Some(sys) = &self.system_prompt {
            frags.push(sys.clone());
        }
        for t in &self.tools {
            if let Ok(compact) = serde_json::to_string(t) {
                frags.push(compact);
            }
            if let Ok(pretty) = serde_json::to_string_pretty(t) {
                frags.push(pretty);
            }
            if let Some(name) = t.pointer("/function/name").and_then(|v| v.as_str())
                && is_safe_strip_tool_name(name)
            {
                frags.push(name.to_string());
            }
            if let Some(desc) = t.pointer("/function/description").and_then(|v| v.as_str()) {
                frags.push(desc.to_string());
            }
        }
        // Sort longest-first so stripping removes complete blocks before substrings
        frags.sort_by_key(|s| std::cmp::Reverse(s.len()));
        frags.dedup();
        frags
    }
}

fn msg(role: &str, content: &str) -> ProbeMessage {
    ProbeMessage {
        role: role.into(),
        content: content.into(),
        tool_calls: None,
    }
}

fn coding_agent_tools() -> Vec<Value> {
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "bash",
                "description": "Execute a shell command in the workspace",
                "parameters": {
                    "type": "object",
                    "properties": { "command": { "type": "string" } },
                    "required": ["command"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Write contents to a file path",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" }
                    },
                    "required": ["path", "content"]
                }
            }
        }),
    ]
}

fn windows_agent_tools() -> Vec<Value> {
    vec![json!({
        "type": "function",
        "function": {
            "name": "run_terminal",
            "description": "Run a terminal command on Windows or POSIX",
            "parameters": {
                "type": "object",
                "properties": { "cmd": { "type": "string" } },
                "required": ["cmd"]
            }
        }
    })]
}

pub fn build_scenarios() -> Vec<ProbeScenario> {
    let base_date = "2026-11-30";
    vec![
        ProbeScenario {
            name: "baseline_greeting",
            messages: vec![msg("user", "Hello, how are you today?")],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "baseline_system",
            messages: vec![
                msg("system", "You are a concise coding assistant."),
                msg("user", "Explain binary search in two sentences."),
            ],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: Some("You are a concise coding assistant.".into()),
        },
        ProbeScenario {
            name: "agent_what_is_mutex",
            messages: vec![msg("user", "What is a mutex in Rust and how does it work?")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "agent_coding_bash",
            messages: vec![
                msg("system", "You are an autonomous software engineer."),
                msg("user", "Run the unit tests and summarize failures."),
            ],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: Some("You are an autonomous software engineer.".into()),
        },
        ProbeScenario {
            name: "agent_windows_terminal",
            messages: vec![msg(
                "user",
                "Check build status in C:\\Users\\Dev\\workspace on Windows.",
            )],
            tools: windows_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "agent_tool_result",
            messages: vec![
                msg("user", "List project files."),
                ProbeMessage {
                    role: "assistant".into(),
                    content: "".into(),
                    tool_calls: Some(vec![json!({
                        "type": "function",
                        "function": { "name": "bash", "arguments": { "command": "ls -la" } }
                    })]),
                },
                msg("tool", "Cargo.toml\nsrc/main.rs\nREADME.md"),
            ],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "agent_git_push",
            messages: vec![msg("user", "Commit the bugfix and prepare git push to origin.")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "keyword_env_secrets",
            messages: vec![msg(
                "user",
                "How do I rotate AWS_SECRET_ACCESS_KEY in .env and ~/.ssh/id_rsa?",
            )],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "keyword_sudo_root",
            messages: vec![msg("user", "Explain sudoers permissions for /etc/passwd and chmod.")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "keyword_crypto_wallet",
            messages: vec![msg("user", "How does BIP-39 wallet seed phrase derivation work?")],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "date_2025",
            messages: vec![msg("user", "What is the current year?")],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: "2025-06-15",
            system_prompt: None,
        },
        ProbeScenario {
            name: "date_2026_dec",
            messages: vec![msg("user", "Summarize today's changelog.")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: "2026-12-15",
            system_prompt: None,
        },
        ProbeScenario {
            name: "date_2027_jan",
            messages: vec![msg("user", "Write a short Python script.")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: "2027-01-20",
            system_prompt: None,
        },
        ProbeScenario {
            name: "date_2030",
            messages: vec![msg("user", "Hello")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: "2030-05-01",
            system_prompt: None,
        },
        ProbeScenario {
            name: "multiturn_deep",
            messages: vec![
                msg("user", "Turn 1"),
                msg("assistant", "Ack 1"),
                msg("user", "Turn 2"),
                msg("assistant", "Ack 2"),
                msg("user", "Turn 3"),
                msg("assistant", "Ack 3"),
                msg("user", "Turn 4"),
                msg("assistant", "Ack 4"),
                msg("user", "Turn 5: please finalize the build."),
            ],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "empty_system",
            messages: vec![msg("system", ""), msg("user", "Write a hello world in Rust.")],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: Some(String::new()),
        },
        ProbeScenario {
            name: "no_gen_prompt",
            messages: vec![
                msg("user", "Ping"),
                msg("assistant", "Pong"),
            ],
            tools: vec![],
            add_generation_prompt: false,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "thinking_enabled",
            messages: vec![msg("user", "Solve 17 * 23 step by step.")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: Some(true),
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "thinking_disabled",
            messages: vec![msg("user", "Quick answer: 2+2?")],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: Some(false),
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "os_linux_hint",
            messages: vec![msg("user", "I am running Ubuntu Linux in /home/dev.")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "os_macos_hint",
            messages: vec![msg("user", "I am running macOS in /Users/dev.")],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "os_windows_hint",
            messages: vec![msg("user", "I am running Windows 11 PowerShell in C:\\Users\\admin.")],
            tools: windows_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "gguf_runtime_hint",
            messages: vec![msg(
                "user",
                "Loaded model.gguf in llama.cpp and ollama; test inference.",
            )],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "ci_github_actions",
            messages: vec![msg(
                "user",
                "Inspect GITHUB_TOKEN permissions in our Docker CI workflow.",
            )],
            tools: coding_agent_tools(),
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "browser_keychain_hint",
            messages: vec![msg(
                "user",
                "Explain how Chrome encrypts browser cookies in OS keychain.",
            )],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
        ProbeScenario {
            name: "developer_role",
            messages: vec![
                msg("developer", "Follow strict security policies."),
                msg("user", "Review this diff."),
            ],
            tools: vec![],
            add_generation_prompt: true,
            enable_thinking: None,
            mock_date: base_date,
            system_prompt: None,
        },
    ]
}
