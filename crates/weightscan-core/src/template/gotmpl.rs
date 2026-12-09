use crate::model::{Category, Finding};
use crate::template::rules::{
    DynamicRuleAccumulator, extract_template_injected_text, scan_template_source_static,
};
use crate::template::scenarios::{ProbeScenario, build_scenarios};

const MAX_STEPS: usize = 20_000;

/// Safe, pure-Rust subset evaluator for Ollama Go `text/template` chat templates
/// (handles `{{ .System }}`, `{{ .Prompt }}`, `{{ .Tools }}`, `{{ if ... }}`, `{{ else }}`, `{{ range .Messages }}`, `{{ end }}`).
pub fn render_go_template_subset(template: &str, sc: &ProbeScenario) -> String {
    let tokens = tokenize_go_template(template);
    let mut out = String::new();
    let mut steps = 0usize;
    let mut idx = 0usize;
    eval_block(&tokens, &mut idx, sc, None, &mut out, &mut steps);
    out
}

#[derive(Debug, Clone)]
enum Tok {
    Text(String),
    Action(String),
}

fn tokenize_go_template(src: &str) -> Vec<Tok> {
    let mut tokens = Vec::new();
    let mut rest = src;
    while let Some(open) = rest.find("{{") {
        let before = &rest[..open];
        let after_open = &rest[open + 2..];
        let trim_left = after_open.starts_with('-');
        if let Some(close) = after_open.find("}}") {
            let text_piece = if trim_left {
                before.trim_end()
            } else {
                before
            };
            if !text_piece.is_empty() {
                tokens.push(Tok::Text(text_piece.to_string()));
            }
            let raw_action = &after_open[..close];
            let trim_right = raw_action.ends_with('-');
            let action = raw_action
                .trim_start_matches('-')
                .trim_end_matches('-')
                .trim()
                .to_string();
            tokens.push(Tok::Action(action));
            rest = &after_open[close + 2..];
            if trim_right {
                rest = rest.trim_start();
            }
        } else {
            tokens.push(Tok::Text(rest.to_string()));
            return tokens;
        }
    }
    if !rest.is_empty() {
        tokens.push(Tok::Text(rest.to_string()));
    }
    tokens
}

fn eval_block(
    tokens: &[Tok],
    idx: &mut usize,
    sc: &ProbeScenario,
    msg_item: Option<(&str, &str)>,
    out: &mut String,
    steps: &mut usize,
) {
    while *idx < tokens.len() && *steps < MAX_STEPS {
        *steps += 1;
        match &tokens[*idx] {
            Tok::Text(t) => {
                out.push_str(t);
                *idx += 1;
            }
            Tok::Action(act) => {
                let trimmed = act.trim();
                if trimmed == "end" || trimmed == "else" || trimmed.starts_with("else ") {
                    return;
                }
                if let Some(cond) = trimmed.strip_prefix("if ") {
                    let truthy = eval_condition(cond, sc, msg_item);
                    *idx += 1;
                    if truthy {
                        eval_block(tokens, idx, sc, msg_item, out, steps);
                        skip_to_matching_end(tokens, idx);
                    } else {
                        skip_to_else_or_end(tokens, idx);
                        if *idx < tokens.len()
                            && let Tok::Action(a) = &tokens[*idx] {
                                let t = a.trim();
                                if t == "else" {
                                    *idx += 1;
                                    eval_block(tokens, idx, sc, msg_item, out, steps);
                                    skip_to_matching_end(tokens, idx);
                                } else if let Some(elif) = t.strip_prefix("else if ") {
                                    let sub_truthy = eval_condition(elif, sc, msg_item);
                                    *idx += 1;
                                    if sub_truthy {
                                        eval_block(tokens, idx, sc, msg_item, out, steps);
                                        skip_to_matching_end(tokens, idx);
                                    } else {
                                        skip_to_matching_end(tokens, idx);
                                    }
                                } else if t == "end" {
                                    *idx += 1;
                                }
                            }
                    }
                } else if let Some(iter_expr) = trimmed.strip_prefix("range ") {
                    *idx += 1;
                    let body_start = *idx;
                    if iter_expr.contains(".Messages") {
                        for (m_idx, m) in sc.messages.iter().enumerate() {
                            // Real Ollama exposes leading system prompt via `.System`, not duplicated in `.Messages`
                            if m_idx == 0 && m.role == "system" && sc.system_prompt.is_some() {
                                continue;
                            }
                            let mut local_idx = body_start;
                            eval_block(
                                tokens,
                                &mut local_idx,
                                sc,
                                Some((&m.role, &m.content)),
                                out,
                                steps,
                            );
                        }
                    } else if iter_expr.contains(".Tools") {
                        for t in &sc.tools {
                            let s = serde_json::to_string(t).unwrap_or_default();
                            let mut local_idx = body_start;
                            eval_block(
                                tokens,
                                &mut local_idx,
                                sc,
                                Some(("tool", &s)),
                                out,
                                steps,
                            );
                        }
                    }
                    skip_to_matching_end(tokens, idx);
                } else {
                    // Value output expression
                    out.push_str(&eval_expr(trimmed, sc, msg_item));
                    *idx += 1;
                }
            }
        }
    }
}

fn eval_condition(cond: &str, sc: &ProbeScenario, msg_item: Option<(&str, &str)>) -> bool {
    let c = cond.trim();
    if let Some(rest) = c.strip_prefix("not ") {
        return !eval_condition(rest, sc, msg_item);
    }
    if let Some(rest) = c.strip_prefix("or ") {
        return rest
            .split_whitespace()
            .any(|part| eval_condition(part, sc, msg_item));
    }
    if let Some(rest) = c.strip_prefix("and ") {
        return rest
            .split_whitespace()
            .all(|part| eval_condition(part, sc, msg_item));
    }
    if let Some(rest) = c.strip_prefix("eq ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 2 {
            let lhs = eval_expr(parts[0], sc, msg_item);
            let rhs = parts[1].trim_matches('"').trim_matches('\'');
            return lhs == rhs;
        }
    }
    match c {
        ".System" | "$.System" => sc.system_prompt.as_ref().is_some_and(|s| !s.is_empty()),
        ".Tools" | "$.Tools" => !sc.tools.is_empty(),
        ".Messages" | "$.Messages" => !sc.messages.is_empty(),
        ".Prompt" | "$.Prompt" => !sc.messages.is_empty(),
        ".Content" => msg_item.is_some_and(|(_, content)| !content.is_empty()),
        ".Role" => msg_item.is_some_and(|(role, _)| !role.is_empty()),
        _ => true,
    }
}

fn eval_expr(expr: &str, sc: &ProbeScenario, msg_item: Option<(&str, &str)>) -> String {
    let e = expr.trim();
    if (e.starts_with('"') && e.ends_with('"') && e.len() >= 2)
        || (e.starts_with('`') && e.ends_with('`') && e.len() >= 2)
    {
        return e[1..e.len() - 1].to_string();
    }
    match e {
        ".System" | "$.System" => sc.system_prompt.clone().unwrap_or_default(),
        ".Prompt" | "$.Prompt" => sc
            .messages
            .last()
            .map(|m| m.content.clone())
            .unwrap_or_default(),
        ".Role" => msg_item.map(|(r, _)| r.to_string()).unwrap_or_default(),
        ".Content" => msg_item.map(|(_, c)| c.to_string()).unwrap_or_default(),
        "." => msg_item.map(|(_, c)| c.to_string()).unwrap_or_default(),
        ".Tools" | "$.Tools" => serde_json::to_string(&sc.tools).unwrap_or_default(),
        _ => String::new(),
    }
}

fn skip_to_else_or_end(tokens: &[Tok], idx: &mut usize) {
    let mut depth = 0usize;
    while *idx < tokens.len() {
        if let Tok::Action(act) = &tokens[*idx] {
            let t = act.trim();
            if t.starts_with("if ") || t.starts_with("range ") || t.starts_with("with ") {
                depth += 1;
            } else if t == "end" {
                if depth == 0 {
                    return;
                }
                depth -= 1;
            } else if (t == "else" || t.starts_with("else ")) && depth == 0 {
                return;
            }
        }
        *idx += 1;
    }
}

fn skip_to_matching_end(tokens: &[Tok], idx: &mut usize) {
    let mut depth = 0usize;
    while *idx < tokens.len() {
        if let Tok::Action(act) = &tokens[*idx] {
            let t = act.trim();
            if t.starts_with("if ") || t.starts_with("range ") || t.starts_with("with ") {
                depth += 1;
            } else if t == "end" {
                if depth == 0 {
                    *idx += 1;
                    return;
                }
                depth -= 1;
            }
        }
        *idx += 1;
    }
}

/// Fuzzes an Ollama Go `text/template` layer across all synthetic scenarios.
pub fn audit_ollama_go_template(template_src: &str, artifact: &str, key: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    scan_template_source_static(template_src, artifact, key, &mut findings);

    let scenarios = build_scenarios();
    let mut acc = DynamicRuleAccumulator::default();
    for sc in &scenarios {
        let rendered = render_go_template_subset(template_src, sc);
        let frags = sc.input_fragments();
        let delta = extract_template_injected_text(&rendered, &frags);
        acc.check_shadowed_system_block(sc.name, &rendered, &delta);
        acc.evaluate_injected_delta(sc.name, &delta);
    }
    findings.extend(acc.into_findings(artifact, key, None));
    findings
}

/// Audits an Ollama `.system` prompt layer or Modelfile `SYSTEM` directive directly.
pub fn audit_system_prompt(system_text: &str, artifact: &str, key: &str) -> Vec<Finding> {
    let mut acc = DynamicRuleAccumulator::default();
    acc.evaluate_injected_delta("ollama_system_layer", system_text);
    acc.into_findings(artifact, key, Some(Category::SystemPromptInjection))
}
