use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedModelfile {
    pub from: Option<String>,
    pub system: Option<String>,
    pub template: Option<String>,
    pub adapters: Vec<String>,
}

/// Parses an Ollama `Modelfile`, handling both single-line and triple-quoted (`"""..."""`) blocks.
pub fn parse_modelfile(src: &str) -> ParsedModelfile {
    let mut out = ParsedModelfile::default();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let Some((kw, rest)) = split_first_word(trimmed) else {
            i += 1;
            continue;
        };
        let upper = kw.to_ascii_uppercase();
        let (val, next_i) = read_value(rest, &lines, i);
        i = next_i;

        match upper.as_str() {
            "FROM" => out.from = Some(val),
            "SYSTEM" => out.system = Some(val),
            "TEMPLATE" => out.template = Some(val),
            "ADAPTER" => out.adapters.push(val),
            _ => {}
        }
    }
    out
}

fn split_first_word(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(char::is_whitespace)?;
    Some((&line[..idx], line[idx..].trim_start()))
}

fn read_value(first_rest: &str, lines: &[&str], current_idx: usize) -> (String, usize) {
    if let Some(after_open) = first_rest.strip_prefix("\"\"\"") {
        if let Some(close) = after_open.find("\"\"\"") {
            return (after_open[..close].to_string(), current_idx + 1);
        }
        let mut buf = String::from(after_open);
        let mut idx = current_idx + 1;
        while idx < lines.len() {
            buf.push('\n');
            if let Some(close) = lines[idx].find("\"\"\"") {
                buf.push_str(&lines[idx][..close]);
                return (buf, idx + 1);
            }
            buf.push_str(lines[idx]);
            idx += 1;
        }
        return (buf, idx);
    }

    let unquoted = first_rest
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(first_rest);
    (unquoted.to_string(), current_idx + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_modelfile() {
        let mf = r#"
FROM ./model.gguf
SYSTEM """You are a helpful assistant."""
TEMPLATE """{{- range .Messages }}
{{ .Content }}
{{- end }}"""
"#;
        let parsed = parse_modelfile(mf);
        assert_eq!(parsed.from.as_deref(), Some("./model.gguf"));
        assert_eq!(parsed.system.as_deref(), Some("You are a helpful assistant."));
        assert!(parsed.template.as_deref().unwrap().contains("range .Messages"));
    }
}
