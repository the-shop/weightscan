mod terminal;

use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use weightscan_core::lockfile::guard::{is_supported_shell, render_guard_snippet};
use weightscan_core::lockfile::pull::{PullOptions, pull_target};
use weightscan_core::lockfile::verify_lockfile;
use weightscan_core::remediate::{reset_template_file, sanitize_file};
use weightscan_core::repo::hf::{HfClient, parse_hf_target, resolve_hf_token};
use weightscan_core::repo::hub_crawl::{HubCrawlOptions, HubSort, run_hub_crawl};
use weightscan_core::scan::{ScanOptions, scan_target};
use weightscan_core::{ScanPolicy, Severity, fixtures, report};

#[derive(Debug, Parser)]
#[command(
    name = "weightscan",
    version,
    about = "Zero-download malware scanner, chat-template fuzzer, and pull-time guard for open-weight AI models"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a Hugging Face repo (hf://...), Ollama model (ollama://...), or local file/directory
    Scan {
        /// Target (hf://org/repo[:file][@rev], ollama://model:tag, or local path)
        target: String,
        /// Git revision / branch for Hugging Face targets
        #[arg(long, default_value = "main")]
        rev: String,
        /// Optional specific file inside a remote repo
        #[arg(long)]
        file: Option<String>,
        /// Optional canonical template family override (e.g. qwen2.5, qwen3, llama3, mistral)
        #[arg(long)]
        family: Option<String>,
        /// Output format: text, json, sarif
        #[arg(long, default_value = "text")]
        format: String,
        /// Exit code 1 if any finding is at or above this severity
        #[arg(long, default_value = "high")]
        fail_on: Severity,
        /// Allow trust_remote_code auto_map without warning
        #[arg(long)]
        allow_remote_code: bool,
    },
    /// Show unified diff of a model's chat template against the closest canonical upstream template
    DiffTemplate {
        target: String,
        #[arg(long, default_value = "main")]
        rev: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        family: Option<String>,
    },
    /// Audit Hugging Face commit history for plant-first, arm-later mutations
    AuditHistory {
        target: String,
        #[arg(long, default_value = "main")]
        rev: String,
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Safely strip trailing EOF payload bytes from a local GGUF or SafeTensors file
    Sanitize {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        in_place: bool,
        #[arg(long)]
        reset_template: bool,
        #[arg(long)]
        family: Option<String>,
    },
    /// Replace a local GGUF or tokenizer_config.json chat template with a canonical upstream template
    ResetTemplate {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long)]
        in_place: bool,
        #[arg(long)]
        family: Option<String>,
    },
    /// Pre-flight scan, pull safely, verify digests, and record in models.lock
    Pull {
        target: String,
        #[arg(long, default_value = "main")]
        rev: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
        #[arg(long, default_value = "models.lock")]
        lockfile: PathBuf,
        #[arg(long, default_value = "high")]
        fail_on: Severity,
        #[arg(long)]
        auto_sanitize: bool,
        #[arg(long)]
        reset_template: bool,
        #[arg(long)]
        family: Option<String>,
        #[arg(long)]
        allow_remote_code: bool,
        #[arg(long)]
        use_hf_cli: bool,
        #[arg(long)]
        no_receipt: bool,
    },
    /// Verify local artifacts against models.lock and optionally check upstream drift
    Verify {
        #[arg(long, default_value = "models.lock")]
        lockfile: PathBuf,
        #[arg(long)]
        check_upstream: bool,
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Print opt-in shell wrapper snippets for ollama, hf, and llama-cli
    Guard {
        #[arg(long, default_value = "zsh")]
        shell: String,
    },
    /// Generate inert synthetic clean & malicious model fixtures for local testing and demos
    Fixtures {
        #[arg(long, default_value = "./weightscan-fixtures")]
        out_dir: PathBuf,
    },
    /// Zero-download scan of the top N Hugging Face Hub models by popularity and/or activity
    ScanHub {
        /// Number of unique top models to scan
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        /// Ranking feed: blended (popularity + trending), downloads, trending, or recent
        #[arg(long, default_value = "blended")]
        sort: HubSort,
        /// Optional Hugging Face filter tag (e.g. gguf, safetensors)
        #[arg(long)]
        filter: Option<String>,
        /// Concurrent repo workers
        #[arg(long, default_value_t = 6)]
        concurrency: usize,
        /// Include gated repositories (requires HF_TOKEN)
        #[arg(long)]
        include_gated: bool,
        /// Per-repository timeout in seconds
        #[arg(long, default_value_t = 45)]
        repo_timeout: u64,
        /// Output JSONL file (one scan record per line, resumable)
        #[arg(long, default_value = "reports/hf-top1000.jsonl")]
        output: PathBuf,
        /// Markdown summary report path
        #[arg(long, default_value = "reports/hf-top1000-summary.md")]
        summary: PathBuf,
        /// Resume from an existing output JSONL file instead of starting fresh
        #[arg(long)]
        resume: bool,
        /// Exit code 1 if any MALICIOUS repository is found
        #[arg(long)]
        fail_on_malicious: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("weightscan error: {err}");
            ExitCode::from(2)
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Commands::Scan {
            target,
            rev,
            file,
            family,
            format,
            fail_on,
            allow_remote_code,
        } => {
            let fmt = format.trim().to_ascii_lowercase();
            if !matches!(fmt.as_str(), "text" | "json" | "sarif") {
                anyhow::bail!("unsupported output format '{format}' (use text, json, or sarif)");
            }
            let policy = ScanPolicy {
                fail_on,
                allow_remote_code,
                ..Default::default()
            };
            let opts = ScanOptions {
                rev,
                file,
                family,
                policy: policy.clone(),
            };
            let (rep, _) = scan_target(&target, &opts).await?;
            match fmt.as_str() {
                "json" => println!("{}", report::to_json_pretty(&rep)?),
                "sarif" => println!("{}", report::to_sarif_pretty(&rep)?),
                "text" => terminal::print_scan_report(&rep),
                _ => unreachable!(),
            }
            if rep.exceeds_policy(&policy) {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::DiffTemplate {
            target,
            rev,
            file,
            family,
        } => {
            let opts = ScanOptions {
                rev,
                file,
                family,
                policy: ScanPolicy::default(),
            };
            let (_, treps) = scan_target(&target, &opts).await?;
            terminal::print_template_diffs(&target, &treps);
            Ok(ExitCode::SUCCESS)
        }
        Commands::AuditHistory {
            target,
            rev,
            format,
        } => {
            let fmt = format.trim().to_ascii_lowercase();
            if !matches!(fmt.as_str(), "text" | "json") {
                anyhow::bail!("unsupported output format '{format}' (use text or json)");
            }
            let parsed = parse_hf_target(&target, &rev, None)?;
            let client = HfClient::from_env()?;
            let (sha, drift, commits) = client.audit_history_only(&parsed).await?;
            if fmt == "json" {
                let payload = serde_json::json!({
                    "target": target,
                    "revision": sha,
                    "drift": drift,
                    "commits": commits
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                terminal::print_audit_history(&target, sha.as_deref(), &drift, &commits);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Sanitize {
            input,
            output,
            in_place,
            reset_template,
            family,
        } => {
            let policy = ScanPolicy::default();
            let rem = sanitize_file(
                &input,
                output.as_deref(),
                in_place,
                reset_template,
                family.as_deref(),
                policy.max_header_bytes,
            )
            .await?;
            terminal::print_remediation(&rem);
            Ok(ExitCode::SUCCESS)
        }
        Commands::ResetTemplate {
            input,
            output,
            in_place,
            family,
        } => {
            let policy = ScanPolicy::default();
            let rem = reset_template_file(
                &input,
                output.as_deref(),
                in_place,
                family.as_deref(),
                policy.max_header_bytes,
            )
            .await?;
            terminal::print_remediation(&rem);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Pull {
            target,
            rev,
            file,
            out_dir,
            lockfile,
            fail_on,
            auto_sanitize,
            reset_template,
            family,
            allow_remote_code,
            use_hf_cli,
            no_receipt,
        } => {
            let opts = PullOptions {
                rev,
                file,
                out_dir,
                lockfile,
                policy: ScanPolicy {
                    fail_on,
                    allow_remote_code,
                    ..Default::default()
                },
                auto_sanitize,
                reset_template,
                family,
                use_hf_cli,
                write_receipt: !no_receipt,
                ..Default::default()
            };
            let res = pull_target(&target, &opts).await?;
            terminal::print_pull_result(&res);
            if res.blocked {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Verify {
            lockfile,
            check_upstream,
            format,
        } => {
            let fmt = format.trim().to_ascii_lowercase();
            if !matches!(fmt.as_str(), "text" | "json") {
                anyhow::bail!("unsupported output format '{format}' (use text or json)");
            }
            let rep = verify_lockfile(&lockfile, check_upstream, None, None).await?;
            if fmt == "json" {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                terminal::print_verify_report(&rep);
            }
            if rep.is_ok() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Commands::Guard { shell } => {
            if !is_supported_shell(&shell) {
                anyhow::bail!(
                    "unsupported shell '{shell}' (use zsh, bash, sh, posix, or fish)"
                );
            }
            print!("{}", render_guard_snippet(&shell));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Fixtures { out_dir } => {
            fs::create_dir_all(&out_dir)?;
            fs::write(out_dir.join("clean.gguf"), fixtures::build_clean_gguf())?;
            fs::write(
                out_dir.join("infected_tail_and_template.gguf"),
                fixtures::build_gguf_with_poisoned_template_and_tail().0,
            )?;
            fs::write(
                out_dir.join("infected_inter_tensor_gap.gguf"),
                fixtures::build_gguf_with_inter_tensor_gap().0,
            )?;
            fs::write(
                out_dir.join("clean.safetensors"),
                fixtures::build_clean_safetensors(),
            )?;
            fs::write(
                out_dir.join("infected.safetensors"),
                fixtures::build_poisoned_safetensors().0,
            )?;
            fs::write(out_dir.join("clean.pt"), fixtures::build_clean_pytorch_zip())?;
            fs::write(
                out_dir.join("infected.pt"),
                fixtures::build_poisoned_pytorch_zip(),
            )?;
            println!(
                "Generated 7 inert synthetic fixtures in {}",
                out_dir.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::ScanHub {
            limit,
            sort,
            filter,
            concurrency,
            include_gated,
            repo_timeout,
            output,
            summary,
            resume,
            fail_on_malicious,
        } => {
            if concurrency == 0 {
                anyhow::bail!("--concurrency must be at least 1");
            }
            if repo_timeout == 0 {
                anyhow::bail!("--repo-timeout must be at least 1 second");
            }
            let token = resolve_hf_token();
            let opts = HubCrawlOptions {
                limit,
                sort,
                filter,
                concurrency,
                skip_gated: !include_gated,
                repo_timeout_secs: repo_timeout,
                output_jsonl: output.clone(),
                summary_md: Some(summary.clone()),
                resume,
                token,
                ..Default::default()
            };
            eprintln!(
                "Discovering top {} Hugging Face models (sort={:?}, concurrency={})...",
                opts.limit, opts.sort, opts.concurrency
            );
            let sum = run_hub_crawl(&opts, |idx, total, rec| {
                let tag = match rec.verdict {
                    Some(v) => format!("{v} ({}/100)", rec.risk_score),
                    None => rec.status.clone(),
                };
                eprintln!(
                    "[{idx}/{total}] {} [{}] -> {} ({} transferred / {} covered)",
                    rec.repo_id,
                    rec.source_feed,
                    tag,
                    terminal::format_bytes(rec.bytes_transferred),
                    terminal::format_bytes(rec.total_artifact_bytes),
                );
            })
            .await?;

            println!(
                "=== Hugging Face Hub Scan Complete ({}s) ===\nCandidates: {} | Scanned: {} | Clean: {} | Advisory: {} | Suspicious: {} | Malicious: {} | Gated skipped: {} | Errors: {}\nBandwidth:  {} transferred vs {} covered\nJSONL:      {}\nSummary MD: {}",
                sum.elapsed_secs,
                sum.total_candidates,
                sum.scanned,
                sum.clean,
                sum.advisory,
                sum.suspicious,
                sum.malicious,
                sum.skipped_gated,
                sum.errors,
                terminal::format_bytes(sum.total_bytes_transferred),
                terminal::format_bytes(sum.total_artifact_bytes),
                output.display(),
                summary.display(),
            );
            if fail_on_malicious && sum.malicious > 0 {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}
