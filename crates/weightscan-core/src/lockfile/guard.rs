/// Generates opt-in shell wrapper snippets that intercept `ollama`, `hf`, and `llama-cli`
/// invocations to run `weightscan` pre-flight checks automatically.
/// Never modifies user dotfiles automatically.
pub fn render_guard_snippet(shell: &str) -> String {
    match shell.to_ascii_lowercase().as_str() {
        "fish" => FISH_SNIPPET.to_string(),
        _ => POSIX_SNIPPET.to_string(),
    }
}

const POSIX_SNIPPET: &str = r#"# weightscan opt-in pull-time guard (add to ~/.zshrc or ~/.bashrc)
# Set WEIGHTSCAN_BYPASS=1 to skip pre-flight scanning for a single command.

ollama() {
  if [ "${WEIGHTSCAN_BYPASS:-0}" != "1" ] && { [ "$1" = "pull" ] || [ "$1" = "run" ]; } && [ -n "$2" ]; then
    echo "[weightscan] pre-flight scanning ollama://$2 ..." >&2
    if ! weightscan scan "ollama://$2" --fail-on high; then
      echo "[weightscan] BLOCKED ollama $1 $2 (pass WEIGHTSCAN_BYPASS=1 to override)" >&2
      return 1
    fi
  fi
  command ollama "$@"
}

hf() {
  if [ "${WEIGHTSCAN_BYPASS:-0}" != "1" ] && [ "$1" = "download" ] && [ -n "$2" ]; then
    echo "[weightscan] pre-flight scanning hf://$2 ..." >&2
    if ! weightscan scan "hf://$2" --fail-on high; then
      echo "[weightscan] BLOCKED hf download $2 (pass WEIGHTSCAN_BYPASS=1 to override)" >&2
      return 1
    fi
  fi
  command hf "$@"
}

llama-cli() {
  if [ "${WEIGHTSCAN_BYPASS:-0}" != "1" ]; then
    local prev=""
    for arg in "$@"; do
      if [ "$prev" = "-m" ] || [ "$prev" = "--model" ]; then
        if [ -f "$arg" ]; then
          echo "[weightscan] pre-flight scanning local model $arg ..." >&2
          if ! weightscan scan "$arg" --fail-on high; then
            echo "[weightscan] BLOCKED llama-cli -m $arg (pass WEIGHTSCAN_BYPASS=1 to override)" >&2
            return 1
          fi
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
  if test "$WEIGHTSCAN_BYPASS" != "1"; and contains -- "$argv[1]" pull run; and test (count $argv) -ge 2
    echo "[weightscan] pre-flight scanning ollama://$argv[2] ..." >&2
    if not weightscan scan "ollama://$argv[2]" --fail-on high
      echo "[weightscan] BLOCKED ollama $argv[1] $argv[2]" >&2
      return 1
    end
  end
  command ollama $argv
end

function hf --wraps hf
  if test "$WEIGHTSCAN_BYPASS" != "1"; and test "$argv[1]" = "download"; and test (count $argv) -ge 2
    echo "[weightscan] pre-flight scanning hf://$argv[2] ..." >&2
    if not weightscan scan "hf://$argv[2]" --fail-on high
      echo "[weightscan] BLOCKED hf download $argv[2]" >&2
      return 1
    end
  end
  command hf $argv
end
"#;
