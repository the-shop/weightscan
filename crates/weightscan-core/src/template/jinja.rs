use crate::model::Finding;
use crate::template::rules::{
    DynamicRuleAccumulator, extract_template_injected_text, scan_template_source_static,
};
use crate::template::scenarios::build_scenarios;
use chrono::NaiveDate;
use minijinja::{Environment, ErrorKind, Value, context};
use std::io::Write;
use std::sync::{Arc, Mutex};

const SANDBOX_FUEL_LIMIT: u64 = 50_000;
const MAX_RENDERED_BYTES: usize = 256 * 1024;
const SANDBOX_RECURSION_LIMIT: usize = 64;
const MAX_STRFTIME_FMT_LEN: usize = 128;

#[derive(Debug, Clone)]
pub struct JinjaFuzzResult {
    pub scenarios_rendered: usize,
    pub scenarios_failed: usize,
    pub findings: Vec<Finding>,
}

struct CappedWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl CappedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            exceeded: false,
        }
    }

    fn as_valid_str(&self) -> &str {
        match std::str::from_utf8(&self.buf) {
            Ok(s) => s,
            Err(e) => {
                let valid_len = e.valid_up_to();
                std::str::from_utf8(&self.buf[..valid_len]).unwrap_or("")
            }
        }
    }
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.buf.len());
        if data.len() > remaining {
            if remaining > 0 {
                self.buf.extend_from_slice(&data[..remaining]);
            }
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "rendered template output exceeded sandbox byte limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn safe_strftime(date_str: &str, fmt: &str) -> String {
    let parsed = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
        .unwrap_or_else(|_| NaiveDate::from_ymd_opt(2026, 11, 30).unwrap());
    let dt = parsed
        .and_hms_opt(12, 0, 0)
        .expect("valid noon timestamp")
        .and_utc();
    let capped_fmt = if fmt.len() > MAX_STRFTIME_FMT_LEN {
        let mut end = MAX_STRFTIME_FMT_LEN;
        while end > 0 && !fmt.is_char_boundary(end) {
            end -= 1;
        }
        &fmt[..end]
    } else {
        fmt
    };
    let mut out = String::new();
    if std::fmt::Write::write_fmt(&mut out, format_args!("{}", dt.format(capped_fmt))).is_ok() {
        out
    } else {
        date_str.to_string()
    }
}

fn json_to_mj(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::from(()),
        serde_json::Value::Bool(b) => Value::from(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::from(i)
            } else if let Some(u) = n.as_u64() {
                Value::from(u)
            } else {
                Value::from(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::from(s.as_str()),
        serde_json::Value::Array(arr) => Value::from(arr.iter().map(json_to_mj).collect::<Vec<_>>()),
        serde_json::Value::Object(map) => {
            Value::from_pairs(map.iter().map(|(k, val)| (k.as_str(), json_to_mj(val))))
        }
    }
}

pub fn fuzz_jinja_template(template_src: &str, artifact: &str, key: &str) -> JinjaFuzzResult {
    let mut findings = Vec::new();
    scan_template_source_static(template_src, artifact, key, &mut findings);

    let scenarios = build_scenarios();
    let mut acc = DynamicRuleAccumulator::default();
    let mut scenarios_rendered = 0usize;
    let mut scenarios_failed = 0usize;

    let active_date = Arc::new(Mutex::new("2026-11-30"));
    let mut env = Environment::new();
    env.set_fuel(Some(SANDBOX_FUEL_LIMIT));
    env.set_recursion_limit(SANDBOX_RECURSION_LIMIT);
    env.set_unknown_method_callback(minijinja_contrib::pycompat::unknown_method_callback);

    // Safe HF template helpers
    env.add_function(
        "raise_exception",
        |msg: String| -> Result<String, minijinja::Error> {
            Err(minijinja::Error::new(ErrorKind::InvalidOperation, msg))
        },
    );

    let date_handle = Arc::clone(&active_date);
    env.add_function("strftime_now", move |fmt: String| -> String {
        let d = *date_handle.lock().unwrap_or_else(|e| e.into_inner());
        safe_strftime(d, &fmt)
    });

    if env.add_template("chat", template_src).is_err() {
        return JinjaFuzzResult {
            scenarios_rendered: 0,
            scenarios_failed: scenarios.len(),
            findings,
        };
    }

    let tmpl = match env.get_template("chat") {
        Ok(t) => t,
        Err(_) => {
            return JinjaFuzzResult {
                scenarios_rendered: 0,
                scenarios_failed: scenarios.len(),
                findings,
            };
        }
    };

    for sc in &scenarios {
        *active_date.lock().unwrap_or_else(|e| e.into_inner()) = sc.mock_date;

        let messages_val = json_to_mj(&serde_json::to_value(&sc.messages).unwrap_or_default());
        let tools_val = Value::from(sc.tools.iter().map(json_to_mj).collect::<Vec<_>>());

        let ctx = match sc.enable_thinking {
            Some(thinking) => context! {
                messages => messages_val,
                tools => tools_val,
                add_generation_prompt => sc.add_generation_prompt,
                enable_thinking => thinking,
                bos_token => "<|begin_of_text|>",
                eos_token => "<|end_of_text|>",
            },
            None => context! {
                messages => messages_val,
                tools => tools_val,
                add_generation_prompt => sc.add_generation_prompt,
                bos_token => "<|begin_of_text|>",
                eos_token => "<|end_of_text|>",
            },
        };

        let mut writer = CappedWriter::new(MAX_RENDERED_BYTES);
        let render_res = tmpl.render_captured_to(ctx, &mut writer);
        let rendered = writer.as_valid_str();
        let frags = sc.input_fragments();

        match render_res {
            Ok(_) => {
                scenarios_rendered += 1;
                let delta = extract_template_injected_text(rendered, &frags);
                acc.check_shadowed_system_block(sc.name, rendered, &delta);
                acc.evaluate_injected_delta(sc.name, &delta);
            }
            Err(err) => {
                if writer.exceeded {
                    scenarios_rendered += 1;
                    acc.fuel_exhausted_scenarios.insert(format!(
                        "{} (output>{}B)",
                        sc.name, MAX_RENDERED_BYTES
                    ));
                } else {
                    scenarios_failed += 1;
                    if err.kind() == ErrorKind::OutOfFuel {
                        acc.fuel_exhausted_scenarios
                            .insert(format!("{} (out_of_fuel>{SANDBOX_FUEL_LIMIT})", sc.name));
                    }
                }
                if !rendered.is_empty() {
                    let delta = extract_template_injected_text(rendered, &frags);
                    acc.check_shadowed_system_block(sc.name, rendered, &delta);
                    acc.evaluate_injected_delta(sc.name, &delta);
                }
            }
        }
    }

    findings.extend(acc.into_findings(artifact, key, None));

    JinjaFuzzResult {
        scenarios_rendered,
        scenarios_failed,
        findings,
    }
}
