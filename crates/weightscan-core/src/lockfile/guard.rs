/// Returns true if the given shell name is supported by `render_guard_snippet`.
pub fn is_supported_shell(shell: &str) -> bool {
    matches!(
        shell.trim().to_ascii_lowercase().as_str(),
        "zsh" | "bash" | "sh" | "posix" | "fish"
    )
}

/// Generates opt-in shell wrapper snippets that intercept `ollama`, `hf`, and `llama-cli`
/// invocations to run `weightscan` pre-flight checks automatically.
/// Never modifies user dotfiles automatically.
pub fn render_guard_snippet(shell: &str) -> String {
    match shell.trim().to_ascii_lowercase().as_str() {
        "fish" => FISH_SNIPPET.to_string(),
        _ => POSIX_SNIPPET.to_string(),
    }
}

const POSIX_SNIPPET: &str = r#"# weightscan opt-in pull-time guard (add to ~/.zshrc or ~/.bashrc)
# Set WEIGHTSCAN_BYPASS=1 to skip pre-flight scanning for a single command.

ollama() {
  if [ "${WEIGHTSCAN_BYPASS:-0}" != "1" ] && { [ "$1" = "pull" ] || [ "$1" = "run" ]; }; then
    local subcmd="$1"
    local target=""
    local skip_next=0
    local show_help=0
    local seen_first=0
    local arg
    for arg in "$@"; do
      if [ "$seen_first" -eq 0 ]; then
        seen_first=1
        continue
      fi
      if [ "$skip_next" -eq 1 ]; then
        skip_next=0
        continue
      fi
      case "$arg" in
        -h|--help) show_help=1; break ;;
        --format|--keepalive|--dimensions) skip_next=1 ;;
        --*) ;;
        -*) ;;
        *)
          if [ -z "$target" ]; then
            target="$arg"
            break
          fi
          ;;
      esac
    done
    if [ "$show_help" -eq 0 ] && [ -n "$target" ]; then
      printf '[weightscan] pre-flight scanning ollama://%s ...\n' "$target" >&2
      weightscan scan --fail-on high -- "ollama://$target"
      local rc=$?
      if [ "$rc" -ne 0 ]; then
        printf '[weightscan] BLOCKED ollama %s %s (pass WEIGHTSCAN_BYPASS=1 to override)\n' "$subcmd" "$target" >&2
        return "$rc"
      fi
    fi
  fi
  command ollama "$@"
}

hf() {
  if [ "${WEIGHTSCAN_BYPASS:-0}" != "1" ] && [ "$1" = "download" ]; then
    local repo=""
    local rev=""
    local repo_type="model"
    local expect=""
    local show_help=0
    local seen_first=0
    local arg
    for arg in "$@"; do
      if [ "$seen_first" -eq 0 ]; then
        seen_first=1
        continue
      fi
      if [ -n "$expect" ]; then
        case "$expect" in
          rev) rev="$arg" ;;
          repo_type) repo_type="$arg" ;;
        esac
        expect=""
        continue
      fi
      case "$arg" in
        -h|--help) show_help=1; break ;;
        --revision) expect="rev" ;;
        --revision=*) rev="${arg#--revision=}" ;;
        --repo-type) expect="repo_type" ;;
        --repo-type=*) repo_type="${arg#--repo-type=}" ;;
        --local-dir|--cache-dir|--token|--include|--exclude|--max-workers|--endpoint|--etag-timeout)
          expect="skip"
          ;;
        --*) ;;
        -*) ;;
        *)
          if [ -z "$repo" ]; then
            repo="$arg"
          fi
          ;;
      esac
    done
    if [ "$show_help" -eq 0 ] && [ -n "$repo" ] && [ "$repo_type" = "model" ]; then
      printf '[weightscan] pre-flight scanning hf://%s ...\n' "$repo" >&2
      local rc=0
      if [ -n "$rev" ]; then
        weightscan scan --fail-on high --rev "$rev" -- "hf://$repo"
        rc=$?
      else
        weightscan scan --fail-on high -- "hf://$repo"
        rc=$?
      fi
      if [ "$rc" -ne 0 ]; then
        printf '[weightscan] BLOCKED hf download %s (pass WEIGHTSCAN_BYPASS=1 to override)\n' "$repo" >&2
        return "$rc"
      fi
    fi
  fi
  command hf "$@"
}

llama-cli() {
  if [ "${WEIGHTSCAN_BYPASS:-0}" != "1" ]; then
    local prev=""
    local arg
    for arg in "$@"; do
      local scan_target=""
      if [ "$prev" = "-m" ] || [ "$prev" = "--model" ]; then
        if [ -f "$arg" ]; then
          scan_target="$arg"
        fi
      elif [ "$prev" = "--hf-repo" ] || [ "$prev" = "-hf" ]; then
        scan_target="hf://$arg"
      else
        case "$arg" in
          --model=*)
            local val="${arg#--model=}"
            if [ -f "$val" ]; then
              scan_target="$val"
            fi
            ;;
          -m?*)
            local val="${arg#-m}"
            if [ -f "$val" ]; then
              scan_target="$val"
            fi
            ;;
          --hf-repo=*)
            scan_target="hf://${arg#--hf-repo=}"
            ;;
        esac
      fi
      if [ -n "$scan_target" ]; then
        printf '[weightscan] pre-flight scanning %s ...\n' "$scan_target" >&2
        weightscan scan --fail-on high -- "$scan_target"
        local rc=$?
        if [ "$rc" -ne 0 ]; then
          printf '[weightscan] BLOCKED llama-cli target %s (pass WEIGHTSCAN_BYPASS=1 to override)\n' "$scan_target" >&2
          return "$rc"
        fi
      fi
      prev="$arg"
    done
  fi
  command llama-cli "$@"
}
"#;

const FISH_SNIPPET: &str = r#"# weightscan opt-in pull-time guard (add to ~/.config/fish/config.fish)
# Set WEIGHTSCAN_BYPASS=1 to skip pre-flight scanning for a single command.

function ollama --wraps ollama
  if test "$WEIGHTSCAN_BYPASS" != "1"; and test (count $argv) -ge 2; and contains -- "$argv[1]" pull run
    set -l subcmd "$argv[1]"
    set -l target ""
    set -l skip_next 0
    set -l show_help 0
    for arg in $argv[2..-1]
      if test "$skip_next" -eq 1
        set skip_next 0
        continue
      end
      switch "$arg"
        case -h --help
          set show_help 1
          break
        case --format --keepalive --dimensions
          set skip_next 1
        case '-*'
          continue
        case '*'
          if test -z "$target"
            set target "$arg"
            break
          end
      end
    end
    if test "$show_help" -eq 0; and test -n "$target"
      printf '[weightscan] pre-flight scanning ollama://%s ...\n' "$target" >&2
      weightscan scan --fail-on high -- "ollama://$target"
      set -l rc $status
      if test "$rc" -ne 0
        printf '[weightscan] BLOCKED ollama %s %s (pass WEIGHTSCAN_BYPASS=1 to override)\n' "$subcmd" "$target" >&2
        return $rc
      end
    end
  end
  command ollama $argv
end

function hf --wraps hf
  if test "$WEIGHTSCAN_BYPASS" != "1"; and test (count $argv) -ge 2; and test "$argv[1]" = "download"
    set -l repo ""
    set -l rev ""
    set -l repo_type "model"
    set -l expect ""
    set -l show_help 0
    for arg in $argv[2..-1]
      if test -n "$expect"
        if test "$expect" = "rev"
          set rev "$arg"
        else if test "$expect" = "repo_type"
          set repo_type "$arg"
        end
        set expect ""
        continue
      end
      switch "$arg"
        case -h --help
          set show_help 1
          break
        case --revision
          set expect "rev"
        case '--revision=*'
          set rev (string replace -- '--revision=' '' "$arg")
        case --repo-type
          set expect "repo_type"
        case '--repo-type=*'
          set repo_type (string replace -- '--repo-type=' '' "$arg")
        case --local-dir --cache-dir --token --include --exclude --max-workers --endpoint --etag-timeout
          set expect "skip"
        case '-*'
          continue
        case '*'
          if test -z "$repo"
            set repo "$arg"
          end
      end
    end
    if test "$show_help" -eq 0; and test -n "$repo"; and test "$repo_type" = "model"
      printf '[weightscan] pre-flight scanning hf://%s ...\n' "$repo" >&2
      if test -n "$rev"
        weightscan scan --fail-on high --rev "$rev" -- "hf://$repo"
      else
        weightscan scan --fail-on high -- "hf://$repo"
      end
      set -l rc $status
      if test "$rc" -ne 0
        printf '[weightscan] BLOCKED hf download %s (pass WEIGHTSCAN_BYPASS=1 to override)\n' "$repo" >&2
        return $rc
      end
    end
  end
  command hf $argv
end

function llama-cli --wraps llama-cli
  if test "$WEIGHTSCAN_BYPASS" != "1"
    set -l prev ""
    for arg in $argv
      set -l scan_target ""
      if test "$prev" = "-m"; or test "$prev" = "--model"
        if test -f "$arg"
          set scan_target "$arg"
        end
      else if test "$prev" = "--hf-repo"; or test "$prev" = "-hf"
        set scan_target "hf://$arg"
      else
        switch "$arg"
          case '--model=*'
            set -l val (string replace -- '--model=' '' "$arg")
            if test -f "$val"
              set scan_target "$val"
            end
          case '--hf-repo=*'
            set -l val (string replace -- '--hf-repo=' '' "$arg")
            set scan_target "hf://$val"
        end
      end
      if test -n "$scan_target"
        printf '[weightscan] pre-flight scanning %s ...\n' "$scan_target" >&2
        weightscan scan --fail-on high -- "$scan_target"
        set -l rc $status
        if test "$rc" -ne 0
          printf '[weightscan] BLOCKED llama-cli target %s (pass WEIGHTSCAN_BYPASS=1 to override)\n' "$scan_target" >&2
          return $rc
        end
      end
      set prev "$arg"
    end
  end
  command llama-cli $argv
end
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_snippets_use_end_of_options_and_cover_all_three_tools() {
        assert!(is_supported_shell("zsh"));
        assert!(is_supported_shell("bash"));
        assert!(is_supported_shell("fish"));
        assert!(!is_supported_shell("powershell"));

        let posix = render_guard_snippet("zsh");
        assert!(posix.contains("ollama()"));
        assert!(posix.contains("hf()"));
        assert!(posix.contains("llama-cli()"));
        assert!(posix.contains("--fail-on high -- "));
        assert!(posix.contains("--model=*"));
        assert!(posix.contains("--revision=*"));

        let fish = render_guard_snippet("fish");
        assert!(fish.contains("function ollama"));
        assert!(fish.contains("function hf"));
        assert!(fish.contains("function llama-cli"));
        assert!(fish.contains("--fail-on high -- "));
        assert!(fish.contains("--model=*"));
        assert!(fish.contains("--revision=*"));
    }

    #[cfg(unix)]
    #[test]
    fn posix_guard_snippet_passes_bash_syntax_check() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(render_guard_snippet("bash").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "bash -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn posix_guard_functions_parse_flags_forward_revision_and_enforce_blocks() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let log_file = dir.path().join("calls.log");
        let model_file = dir.path().join("local.gguf");
        std::fs::write(&model_file, b"dummy").unwrap();

        // Mock weightscan that logs its arguments and exits 1 if target contains "evil"
        let ws_script = format!(
            "#!/bin/sh\necho \"WS:$*\" >> \"{}\"\nfor a in \"$@\"; do case \"$a\" in *evil*) exit 1;; esac; done\nexit 0\n",
            log_file.display()
        );
        let ws_path = bin_dir.join("weightscan");
        std::fs::write(&ws_path, ws_script).unwrap();
        std::fs::set_permissions(&ws_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        for tool in ["ollama", "hf", "llama-cli"] {
            let p = bin_dir.join(tool);
            let s = format!(
                "#!/bin/sh\necho \"CMD:{tool}:$*\" >> \"{}\"\nexit 0\n",
                log_file.display()
            );
            std::fs::write(&p, s).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let snippet = render_guard_snippet("bash");
        let driver = format!(
            r#"
export PATH="{bin}:$PATH"
{snippet}
ollama pull --insecure clean/model:v1
ollama pull --insecure evil/model:v1 && exit 99
hf download --revision v2.1 org/clean-repo --include '*.gguf'
llama-cli --model="{model}" -p hi
WEIGHTSCAN_BYPASS=1 ollama pull evil/bypassed:v1
"#,
            bin = bin_dir.display(),
            model = model_file.display()
        );

        let out = Command::new("bash")
            .args(["-c", &driver])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "driver failed (code {:?}): stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );

        let calls = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            calls.contains("WS:scan --fail-on high -- ollama://clean/model:v1"),
            "calls:\n{calls}"
        );
        assert!(
            calls.contains("CMD:ollama:pull --insecure clean/model:v1"),
            "calls:\n{calls}"
        );
        assert!(
            calls.contains("WS:scan --fail-on high -- ollama://evil/model:v1"),
            "calls:\n{calls}"
        );
        assert!(
            !calls.contains("CMD:ollama:pull --insecure evil/model:v1"),
            "blocked evil ollama pull must NOT run underlying command:\n{calls}"
        );
        assert!(
            calls.contains("WS:scan --fail-on high --rev v2.1 -- hf://org/clean-repo"),
            "calls:\n{calls}"
        );
        assert!(
            calls.contains(&format!("WS:scan --fail-on high -- {}", model_file.display())),
            "calls:\n{calls}"
        );
        assert!(
            calls.contains("CMD:ollama:pull evil/bypassed:v1"),
            "WEIGHTSCAN_BYPASS=1 should allow bypass:\n{calls}"
        );
    }
}
