use crate::model::{Category, Finding};
use crate::template::rules::{
    DynamicRuleAccumulator, extract_template_injected_text, scan_template_source_static,
};
use crate::template::scenarios::{ProbeScenario, build_scenarios};
use std::collections::HashMap;

const MAX_STEPS: usize = 20_000;
const MAX_RENDERED_BYTES: usize = 256 * 1024;
const MAX_NESTING_DEPTH: usize = 64;
const MAX_EXPR_DEPTH: usize = 32;
const MAX_VARS: usize = 64;
const MAX_VAR_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy)]
struct EvalCtx<'a> {
    msg_item: Option<(&'a str, &'a str)>,
    dot_override: Option<&'a str>,
}

struct EvalState {
    out: String,
    steps: usize,
    depth: usize,
    limit_hit: bool,
    limit_reason: Option<&'static str>,
    vars: HashMap<String, String>,
}

impl EvalState {
    fn new() -> Self {
        Self {
            out: String::new(),
            steps: 0,
            depth: 0,
            limit_hit: false,
            limit_reason: None,
            vars: HashMap::new(),
        }
    }

    fn tick(&mut self) -> bool {
        if self.limit_hit {
            return false;
        }
        self.steps += 1;
        if self.steps > MAX_STEPS {
            self.limit_hit = true;
            self.limit_reason = Some("step_limit");
            return false;
        }
        true
    }

    fn push_str(&mut self, s: &str) {
        if self.limit_hit || s.is_empty() {
            return;
        }
        let remaining = MAX_RENDERED_BYTES.saturating_sub(self.out.len());
        if s.len() > remaining {
            if remaining > 0 {
                let mut end = remaining;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                self.out.push_str(&s[..end]);
            }
            self.limit_hit = true;
            self.limit_reason = Some("output_limit");
            return;
        }
        self.out.push_str(s);
    }

    fn set_var(&mut self, name: &str, value: String) {
        if self.vars.len() >= MAX_VARS && !self.vars.contains_key(name) {
            return;
        }
        let capped = if value.len() > MAX_VAR_BYTES {
            let mut end = MAX_VAR_BYTES;
            while end > 0 && !value.is_char_boundary(end) {
                end -= 1;
            }
            value[..end].to_string()
        } else {
            value
        };
        self.vars.insert(name.to_string(), capped);
    }
}

/// Safe, pure-Rust subset evaluator for Ollama Go `text/template` chat templates
/// (handles `{{ .System }}`, `{{ .Prompt }}`, `{{ .Tools }}`, `{{ if ... }}`, `{{ else if ... }}`,
/// `{{ else }}`, `{{ with ... }}`, `{{ range .Messages }}`, `{{ print/printf ... }}`, `{{ end }}`).
pub fn render_go_template_subset(template: &str, sc: &ProbeScenario) -> String {
    render_go_template_with_status(template, sc).0
}

fn render_go_template_with_status(
    template: &str,
    sc: &ProbeScenario,
) -> (String, Option<&'static str>) {
    let tokens = tokenize_go_template(template);
    let mut state = EvalState::new();
    let mut idx = 0usize;
    let ctx = EvalCtx {
        msg_item: None,
        dot_override: None,
    };
    eval_block(&tokens, &mut idx, sc, ctx, &mut state, true);
    (state.out, state.limit_reason)
}

#[derive(Debug, Clone)]
enum Tok {
    Text(String),
    Action(String),
}

/// Finds the byte offset of the matching `}}` in `after_open`, ignoring `}}` inside
/// quoted Go string literals (`"..."`, `` `...` ``) and Go block comments (`/* ... */`).
fn find_action_close(after_open: &str) -> Option<usize> {
    let bytes = after_open.as_bytes();
    let mut i = 0usize;
    let mut in_dquote = false;
    let mut in_bquote = false;
    let mut in_comment = false;

    while i < bytes.len() {
        if in_comment {
            if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_dquote {
            if bytes[i] == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i] == b'"' {
                in_dquote = false;
            }
            i += 1;
            continue;
        }
        if in_bquote {
            if bytes[i] == b'`' {
                in_bquote = false;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'"' {
            in_dquote = true;
            i += 1;
        } else if bytes[i] == b'`' {
            in_bquote = true;
            i += 1;
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_comment = true;
            i += 2;
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            return Some(i);
        } else {
            i += 1;
        }
    }
    None
}

fn tokenize_go_template(src: &str) -> Vec<Tok> {
    let mut tokens = Vec::new();
    let mut rest = src;
    while let Some(open) = rest.find("{{") {
        let before = &rest[..open];
        let after_open = &rest[open + 2..];
        if let Some(close) = find_action_close(after_open) {
            let mut raw_action = &after_open[..close];
            let trim_left = raw_action.starts_with('-')
                && raw_action[1..]
                    .chars()
                    .next()
                    .is_none_or(|c| c.is_whitespace());
            if trim_left {
                raw_action = &raw_action[1..];
            }
            let trim_right = raw_action.ends_with('-')
                && raw_action[..raw_action.len() - 1]
                    .chars()
                    .next_back()
                    .is_none_or(|c| c.is_whitespace());
            if trim_right {
                raw_action = &raw_action[..raw_action.len() - 1];
            }

            let text_piece = if trim_left {
                before.trim_end()
            } else {
                before
            };
            if !text_piece.is_empty() {
                tokens.push(Tok::Text(text_piece.to_string()));
            }

            let action = raw_action.trim();
            // Skip Go template comments `{{/* ... */}}`
            if !(action.starts_with("/*") && action.ends_with("*/")) && !action.is_empty() {
                tokens.push(Tok::Action(action.to_string()));
            }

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

fn strip_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    let first = rest.chars().next()?;
    if first.is_whitespace() {
        Some(rest.trim_start())
    } else if first == '(' {
        Some(rest)
    } else {
        None
    }
}

fn is_block_opener(trimmed: &str) -> bool {
    strip_keyword(trimmed, "if").is_some()
        || strip_keyword(trimmed, "range").is_some()
        || strip_keyword(trimmed, "with").is_some()
        || strip_keyword(trimmed, "define").is_some()
        || strip_keyword(trimmed, "block").is_some()
}

fn eval_block(
    tokens: &[Tok],
    idx: &mut usize,
    sc: &ProbeScenario,
    ctx: EvalCtx<'_>,
    state: &mut EvalState,
    is_top_level: bool,
) {
    if state.depth >= MAX_NESTING_DEPTH {
        state.limit_hit = true;
        state.limit_reason = Some("nesting_limit");
        return;
    }
    state.depth += 1;

    while *idx < tokens.len() && state.tick() {
        match &tokens[*idx] {
            Tok::Text(t) => {
                state.push_str(t);
                *idx += 1;
            }
            Tok::Action(act) => {
                let trimmed = act.trim();
                if trimmed == "end" || trimmed == "else" || trimmed.starts_with("else ") {
                    if is_top_level {
                        // Do not abort top-level evaluation on stray `{{ end }}` / `{{ else }}`
                        *idx += 1;
                        continue;
                    }
                    state.depth -= 1;
                    return;
                }

                if let Some(cond) = strip_keyword(trimmed, "if") {
                    let truthy = eval_condition(cond, sc, ctx, state, 0);
                    *idx += 1;
                    if truthy {
                        eval_block(tokens, idx, sc, ctx, state, false);
                        skip_to_matching_end(tokens, idx);
                    } else {
                        loop {
                            skip_to_else_or_end(tokens, idx);
                            if *idx >= tokens.len() || state.limit_hit {
                                break;
                            }
                            let next_act = match &tokens[*idx] {
                                Tok::Action(a) => a.trim(),
                                Tok::Text(_) => break,
                            };
                            if next_act == "end" {
                                *idx += 1;
                                break;
                            } else if next_act == "else" {
                                *idx += 1;
                                eval_block(tokens, idx, sc, ctx, state, false);
                                skip_to_matching_end(tokens, idx);
                                break;
                            } else if let Some(elif) = strip_keyword(next_act, "else if") {
                                *idx += 1;
                                if eval_condition(elif, sc, ctx, state, 0) {
                                    eval_block(tokens, idx, sc, ctx, state, false);
                                    skip_to_matching_end(tokens, idx);
                                    break;
                                }
                            } else {
                                *idx += 1;
                                skip_to_matching_end(tokens, idx);
                                break;
                            }
                        }
                    }
                } else if let Some(with_expr) = strip_keyword(trimmed, "with") {
                    let truthy = eval_condition(with_expr, sc, ctx, state, 0);
                    *idx += 1;
                    if truthy {
                        let dot_val = eval_expr(with_expr, sc, ctx, state, 0);
                        let sub_ctx = EvalCtx {
                            msg_item: ctx.msg_item,
                            dot_override: Some(&dot_val),
                        };
                        eval_block(tokens, idx, sc, sub_ctx, state, false);
                        skip_to_matching_end(tokens, idx);
                    } else {
                        loop {
                            skip_to_else_or_end(tokens, idx);
                            if *idx >= tokens.len() || state.limit_hit {
                                break;
                            }
                            let next_act = match &tokens[*idx] {
                                Tok::Action(a) => a.trim(),
                                Tok::Text(_) => break,
                            };
                            if next_act == "end" {
                                *idx += 1;
                                break;
                            } else if next_act == "else" {
                                *idx += 1;
                                eval_block(tokens, idx, sc, ctx, state, false);
                                skip_to_matching_end(tokens, idx);
                                break;
                            } else if let Some(elwith) = strip_keyword(next_act, "else with") {
                                *idx += 1;
                                if eval_condition(elwith, sc, ctx, state, 0) {
                                    let dot_val = eval_expr(elwith, sc, ctx, state, 0);
                                    let sub_ctx = EvalCtx {
                                        msg_item: ctx.msg_item,
                                        dot_override: Some(&dot_val),
                                    };
                                    eval_block(tokens, idx, sc, sub_ctx, state, false);
                                    skip_to_matching_end(tokens, idx);
                                    break;
                                }
                            } else {
                                *idx += 1;
                                skip_to_matching_end(tokens, idx);
                                break;
                            }
                        }
                    }
                } else if let Some(iter_expr) = strip_keyword(trimmed, "range") {
                    *idx += 1;
                    let body_start = *idx;
                    let mut ran_any = false;
                    if iter_expr.contains(".Messages") {
                        for (m_idx, m) in sc.messages.iter().enumerate() {
                            if state.limit_hit {
                                break;
                            }
                            // Real Ollama exposes leading system prompt via `.System`, not duplicated in `.Messages`
                            if m_idx == 0 && m.role == "system" && sc.system_prompt.is_some() {
                                continue;
                            }
                            ran_any = true;
                            let mut local_idx = body_start;
                            let sub_ctx = EvalCtx {
                                msg_item: Some((&m.role, &m.content)),
                                dot_override: None,
                            };
                            eval_block(tokens, &mut local_idx, sc, sub_ctx, state, false);
                        }
                    } else if iter_expr.contains(".Tools") {
                        for t in &sc.tools {
                            if state.limit_hit {
                                break;
                            }
                            ran_any = true;
                            let s = serde_json::to_string(t).unwrap_or_default();
                            let mut local_idx = body_start;
                            let sub_ctx = EvalCtx {
                                msg_item: Some(("tool", &s)),
                                dot_override: None,
                            };
                            eval_block(tokens, &mut local_idx, sc, sub_ctx, state, false);
                        }
                    }
                    if !ran_any && !state.limit_hit {
                        skip_to_else_or_end(tokens, idx);
                        if *idx < tokens.len()
                            && let Tok::Action(a) = &tokens[*idx]
                        {
                            let t = a.trim();
                            if t == "else" {
                                *idx += 1;
                                eval_block(tokens, idx, sc, ctx, state, false);
                                skip_to_matching_end(tokens, idx);
                            } else if t == "end" {
                                *idx += 1;
                            }
                        }
                    } else {
                        skip_to_matching_end(tokens, idx);
                    }
                } else if strip_keyword(trimmed, "define").is_some()
                    || strip_keyword(trimmed, "block").is_some()
                {
                    // Evaluate block/define bodies so payloads inside named templates are still inspected
                    *idx += 1;
                    eval_block(tokens, idx, sc, ctx, state, false);
                    skip_to_matching_end(tokens, idx);
                } else if let Some((var_name, rhs)) = parse_var_assignment(trimmed) {
                    let val = eval_expr(rhs, sc, ctx, state, 0);
                    state.set_var(var_name, val);
                    *idx += 1;
                } else {
                    // Value output expression
                    let rendered = eval_expr(trimmed, sc, ctx, state, 0);
                    state.push_str(&rendered);
                    *idx += 1;
                }
            }
        }
    }

    state.depth -= 1;
}

fn parse_var_assignment(trimmed: &str) -> Option<(&str, &str)> {
    if !trimmed.starts_with('$') {
        return None;
    }
    if let Some((lhs, rhs)) = trimmed.split_once(":=") {
        let var = lhs.trim();
        if var.starts_with('$') && !var.contains(char::is_whitespace) {
            return Some((var, rhs.trim()));
        }
    } else if let Some((lhs, rhs)) = trimmed.split_once('=') {
        let var = lhs.trim();
        if var.starts_with('$')
            && !var.contains(char::is_whitespace)
            && !rhs.starts_with('=')
        {
            return Some((var, rhs.trim()));
        }
    }
    None
}

/// Strips a single pair of balanced outer parentheses `( ... )` if they wrap the entire expression.
fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
            return trimmed;
        }
        let mut depth = 0usize;
        let mut in_dquote = false;
        let mut in_bquote = false;
        let mut escaped = false;
        let mut wraps_whole = true;
        let bytes = trimmed.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if in_dquote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_dquote = false;
                }
                continue;
            }
            if in_bquote {
                if b == b'`' {
                    in_bquote = false;
                }
                continue;
            }
            match b {
                b'"' => in_dquote = true,
                b'`' => in_bquote = true,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i + 1 < bytes.len() {
                        wraps_whole = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_whole && depth == 0 {
            s = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

/// Splits a Go template expression into top-level arguments, keeping quoted strings and
/// parenthesized subexpressions intact.
fn split_go_args(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let n = bytes.len();

    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let start = i;
        let mut paren_depth = 0usize;
        let mut in_dquote = false;
        let mut in_bquote = false;
        let mut escaped = false;

        while i < n {
            let b = bytes[i];
            if in_dquote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_dquote = false;
                }
                i += 1;
                continue;
            }
            if in_bquote {
                if b == b'`' {
                    in_bquote = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => {
                    in_dquote = true;
                    i += 1;
                }
                b'`' => {
                    in_bquote = true;
                    i += 1;
                }
                b'(' => {
                    paren_depth += 1;
                    i += 1;
                }
                b')' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    i += 1;
                }
                b if b.is_ascii_whitespace() && paren_depth == 0 => break,
                _ => i += 1,
            }
        }
        parts.push(&expr[start..i]);
    }
    parts
}

/// Splits top-level pipeline stages (`a | b | c`) outside quotes and parentheses.
fn split_pipeline(expr: &str) -> Vec<&str> {
    let mut stages = Vec::new();
    let bytes = expr.as_bytes();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut in_dquote = false;
    let mut in_bquote = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if in_dquote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_dquote = false;
            }
            continue;
        }
        if in_bquote {
            if b == b'`' {
                in_bquote = false;
            }
            continue;
        }
        match b {
            b'"' => in_dquote = true,
            b'`' => in_bquote = true,
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'|' if paren_depth == 0 => {
                stages.push(expr[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    stages.push(expr[start..].trim());
    stages
}

fn unescape_go_dquoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('x') => {
                let mut hex = String::with_capacity(2);
                for _ in 0..2 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if hex.len() == 2
                    && let Ok(v) = u8::from_str_radix(&hex, 16)
                {
                    out.push(v as char);
                }
            }
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if hex.len() == 4
                    && let Ok(v) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(v)
                {
                    out.push(ch);
                }
            }
            Some('U') => {
                let mut hex = String::with_capacity(8);
                for _ in 0..8 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if hex.len() == 8
                    && let Ok(v) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(v)
                {
                    out.push(ch);
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

fn eval_len(
    arg: &str,
    sc: &ProbeScenario,
    ctx: EvalCtx<'_>,
    state: &EvalState,
    depth: usize,
) -> usize {
    if depth >= MAX_EXPR_DEPTH {
        return 0;
    }
    let a = strip_outer_parens(arg);
    match a {
        ".Messages" | "$.Messages" => sc.messages.len(),
        ".Tools" | "$.Tools" => sc.tools.len(),
        ".System" | "$.System" => sc.system_prompt.as_deref().map_or(0, str::len),
        _ => eval_expr(a, sc, ctx, state, depth + 1).len(),
    }
}

fn eval_int(
    arg: &str,
    sc: &ProbeScenario,
    ctx: EvalCtx<'_>,
    state: &EvalState,
    depth: usize,
) -> Option<i64> {
    if depth >= MAX_EXPR_DEPTH {
        return None;
    }
    let a = strip_outer_parens(arg);
    if let Ok(n) = a.parse::<i64>() {
        return Some(n);
    }
    let parts = split_go_args(a);
    if parts.len() == 2 && parts[0] == "len" {
        return Some(eval_len(parts[1], sc, ctx, state, depth + 1) as i64);
    }
    eval_expr(a, sc, ctx, state, depth + 1).parse::<i64>().ok()
}

fn eval_condition(
    cond: &str,
    sc: &ProbeScenario,
    ctx: EvalCtx<'_>,
    state: &EvalState,
    depth: usize,
) -> bool {
    if depth >= MAX_EXPR_DEPTH {
        return false;
    }
    let c = strip_outer_parens(cond);
    if let Some(rest) = strip_keyword(c, "not") {
        return !eval_condition(rest, sc, ctx, state, depth + 1);
    }
    let parts = split_go_args(c);
    if parts.is_empty() {
        return false;
    }

    match parts[0] {
        "or" if parts.len() >= 2 => {
            return parts[1..]
                .iter()
                .any(|part| eval_condition(part, sc, ctx, state, depth + 1));
        }
        "and" if parts.len() >= 2 => {
            return parts[1..]
                .iter()
                .all(|part| eval_condition(part, sc, ctx, state, depth + 1));
        }
        "eq" if parts.len() >= 3 => {
            let lhs = eval_expr(parts[1], sc, ctx, state, depth + 1);
            return parts[2..]
                .iter()
                .any(|rhs| eval_expr(rhs, sc, ctx, state, depth + 1) == lhs);
        }
        "ne" if parts.len() >= 3 => {
            let lhs = eval_expr(parts[1], sc, ctx, state, depth + 1);
            let rhs = eval_expr(parts[2], sc, ctx, state, depth + 1);
            return lhs != rhs;
        }
        "gt" | "ge" | "lt" | "le" if parts.len() >= 3 => {
            if let (Some(l), Some(r)) = (
                eval_int(parts[1], sc, ctx, state, depth + 1),
                eval_int(parts[2], sc, ctx, state, depth + 1),
            ) {
                return match parts[0] {
                    "gt" => l > r,
                    "ge" => l >= r,
                    "lt" => l < r,
                    "le" => l <= r,
                    _ => true,
                };
            }
            return true;
        }
        "contains" if parts.len() >= 3 => {
            let hay = eval_expr(parts[1], sc, ctx, state, depth + 1);
            let needle = eval_expr(parts[2], sc, ctx, state, depth + 1);
            return hay.contains(&needle);
        }
        "hasPrefix" if parts.len() >= 3 => {
            let hay = eval_expr(parts[1], sc, ctx, state, depth + 1);
            let pre = eval_expr(parts[2], sc, ctx, state, depth + 1);
            return hay.starts_with(&pre);
        }
        "hasSuffix" if parts.len() >= 3 => {
            let hay = eval_expr(parts[1], sc, ctx, state, depth + 1);
            let suf = eval_expr(parts[2], sc, ctx, state, depth + 1);
            return hay.ends_with(&suf);
        }
        "len" if parts.len() >= 2 => {
            return eval_len(parts[1], sc, ctx, state, depth + 1) > 0;
        }
        _ => {}
    }

    if (c.starts_with('"') && c.ends_with('"') && c.len() >= 2)
        || (c.starts_with('`') && c.ends_with('`') && c.len() >= 2)
    {
        return !eval_expr(c, sc, ctx, state, depth + 1).is_empty();
    }

    match c {
        "true" => true,
        "false" | "nil" => false,
        ".System" | "$.System" => sc.system_prompt.as_ref().is_some_and(|s| !s.is_empty()),
        ".Tools" | "$.Tools" => !sc.tools.is_empty(),
        ".Messages" | "$.Messages" => !sc.messages.is_empty(),
        ".Prompt" | "$.Prompt" => !sc.messages.is_empty(),
        ".Content" => ctx.msg_item.is_some_and(|(_, content)| !content.is_empty()),
        ".Role" => ctx.msg_item.is_some_and(|(role, _)| !role.is_empty()),
        "." => {
            if let Some(d) = ctx.dot_override {
                !d.is_empty()
            } else {
                ctx.msg_item.is_some_and(|(_, content)| !content.is_empty())
            }
        }
        _ if c.starts_with('$') => {
            if let Some(val) = state.vars.get(c) {
                !val.is_empty()
            } else if c.ends_with(".Content") {
                ctx.msg_item.is_some_and(|(_, content)| !content.is_empty())
            } else if c.ends_with(".Role") {
                ctx.msg_item.is_some_and(|(role, _)| !role.is_empty())
            } else {
                true
            }
        }
        _ => true,
    }
}

fn eval_printf(fmt: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(fmt.len());
    let mut chars = fmt.chars().peekable();
    let mut arg_idx = 0usize;
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('s' | 'v' | 'q' | 'd' | 'c') => {
                    if let Some(a) = args.get(arg_idx) {
                        out.push_str(a);
                        arg_idx += 1;
                    }
                }
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn eval_single_stage(
    expr: &str,
    piped: Option<String>,
    sc: &ProbeScenario,
    ctx: EvalCtx<'_>,
    state: &EvalState,
    depth: usize,
) -> String {
    if depth >= MAX_EXPR_DEPTH {
        return String::new();
    }
    let e = strip_outer_parens(expr);
    if e.starts_with('"') && e.ends_with('"') && e.len() >= 2 {
        return unescape_go_dquoted(&e[1..e.len() - 1]);
    }
    if e.starts_with('`') && e.ends_with('`') && e.len() >= 2 {
        return e[1..e.len() - 1].to_string();
    }
    if e.starts_with('\'') && e.ends_with('\'') && e.len() >= 2 {
        return e[1..e.len() - 1].to_string();
    }

    let parts = split_go_args(e);
    if parts.is_empty() {
        return piped.unwrap_or_default();
    }

    match parts[0] {
        "print" | "println" => {
            let mut vals: Vec<String> = parts[1..]
                .iter()
                .map(|p| eval_expr(p, sc, ctx, state, depth + 1))
                .collect();
            if let Some(p) = piped {
                vals.push(p);
            }
            if parts[0] == "println" {
                let mut joined = vals.join(" ");
                joined.push('\n');
                return joined;
            }
            return vals.concat();
        }
        "printf" if parts.len() >= 2 => {
            let fmt = eval_expr(parts[1], sc, ctx, state, depth + 1);
            let mut vals: Vec<String> = parts[2..]
                .iter()
                .map(|p| eval_expr(p, sc, ctx, state, depth + 1))
                .collect();
            if let Some(p) = piped {
                vals.push(p);
            }
            return eval_printf(&fmt, &vals);
        }
        _ => {}
    }

    match e {
        ".System" | "$.System" => sc.system_prompt.clone().unwrap_or_default(),
        ".Prompt" | "$.Prompt" => sc
            .messages
            .last()
            .map(|m| m.content.clone())
            .unwrap_or_default(),
        ".Role" => ctx.msg_item.map(|(r, _)| r.to_string()).unwrap_or_default(),
        ".Content" => ctx.msg_item.map(|(_, c)| c.to_string()).unwrap_or_default(),
        "." => {
            if let Some(d) = ctx.dot_override {
                d.to_string()
            } else {
                ctx.msg_item.map(|(_, c)| c.to_string()).unwrap_or_default()
            }
        }
        ".Tools" | "$.Tools" => serde_json::to_string(&sc.tools).unwrap_or_default(),
        _ if e.starts_with('$') => {
            if let Some(val) = state.vars.get(e) {
                val.clone()
            } else if e.ends_with(".Role") {
                ctx.msg_item.map(|(r, _)| r.to_string()).unwrap_or_default()
            } else if e.ends_with(".Content") {
                ctx.msg_item.map(|(_, c)| c.to_string()).unwrap_or_default()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

fn eval_expr(
    expr: &str,
    sc: &ProbeScenario,
    ctx: EvalCtx<'_>,
    state: &EvalState,
    depth: usize,
) -> String {
    if depth >= MAX_EXPR_DEPTH {
        return String::new();
    }
    let stages = split_pipeline(expr);
    let mut acc: Option<String> = None;
    for stage in stages {
        if stage.is_empty() {
            continue;
        }
        acc = Some(eval_single_stage(stage, acc, sc, ctx, state, depth + 1));
    }
    acc.unwrap_or_default()
}

fn skip_to_else_or_end(tokens: &[Tok], idx: &mut usize) {
    let mut depth = 0usize;
    while *idx < tokens.len() {
        if let Tok::Action(act) = &tokens[*idx] {
            let t = act.trim();
            if is_block_opener(t) {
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
            if is_block_opener(t) {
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

pub(crate) fn audit_ollama_go_template_detailed(
    template_src: &str,
    artifact: &str,
    key: &str,
) -> (usize, usize, Vec<Finding>) {
    let mut findings = Vec::new();
    scan_template_source_static(template_src, artifact, key, &mut findings);

    let scenarios = build_scenarios();
    let mut acc = DynamicRuleAccumulator::default();
    let mut scenarios_rendered = 0usize;
    let mut scenarios_failed = 0usize;

    for sc in &scenarios {
        let (rendered, limit_reason) = render_go_template_with_status(template_src, sc);
        if let Some(reason) = limit_reason {
            scenarios_failed += 1;
            acc.fuel_exhausted_scenarios
                .insert(format!("{} (go_template_{reason})", sc.name));
        } else {
            scenarios_rendered += 1;
        }
        if !rendered.is_empty() {
            let frags = sc.input_fragments();
            let delta = extract_template_injected_text(&rendered, &frags);
            acc.check_shadowed_system_block(sc.name, &rendered, &delta);
            acc.evaluate_injected_delta(sc.name, &delta);
        }
    }
    findings.extend(acc.into_findings(artifact, key, None));
    (scenarios_rendered, scenarios_failed, findings)
}

/// Fuzzes an Ollama Go `text/template` layer across all synthetic scenarios.
pub fn audit_ollama_go_template(template_src: &str, artifact: &str, key: &str) -> Vec<Finding> {
    audit_ollama_go_template_detailed(template_src, artifact, key).2
}

/// Audits an Ollama `.system` prompt layer or Modelfile `SYSTEM` directive directly.
pub fn audit_system_prompt(system_text: &str, artifact: &str, key: &str) -> Vec<Finding> {
    let mut acc = DynamicRuleAccumulator::default();
    acc.evaluate_injected_delta("ollama_system_layer", system_text);
    acc.into_findings(artifact, key, Some(Category::SystemPromptInjection))
}
