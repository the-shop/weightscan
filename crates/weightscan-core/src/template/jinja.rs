use crate::model::Finding;
use crate::template::rules::{
    DynamicRuleAccumulator, extract_template_injected_text, scan_template_source_static,
};
use crate::template::scenarios::build_scenarios;
use chrono::NaiveDate;
use minijinja::{Environment, ErrorKind, Value, context};

const SANDBOX_FUEL_LIMIT: u64 = 50_000;
const MAX_RENDERED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct JinjaFuzzResult {
    pub scenarios_rendered: usize,
    pub scenarios_failed: usize,
    pub findings: Vec<Finding>,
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

    for sc in &scenarios {
        let mut env = Environment::new();
        env.set_fuel(Some(SANDBOX_FUEL_LIMIT));
        env.set_unknown_method_callback(minijinja_contrib::pycompat::unknown_method_callback);

        // Safe HF template helpers
        env.add_function("raise_exception", |msg: String| -> Result<String, minijinja::Error> {
            Err(minijinja::Error::new(ErrorKind::InvalidOperation, msg))
        });

        let date_str = sc.mock_date.to_string();
        env.add_function("strftime_now", move |fmt: String| -> String {
            let parsed = NaiveDate::parse_from_str(&date_str, "%Y-%m-%d")
                .unwrap_or_else(|_| NaiveDate::from_ymd_opt(2026, 11, 30).unwrap());
            parsed.format(&fmt).to_string()
        });

        if env.add_template("chat", template_src).is_err() {
            scenarios_failed += 1;
            continue;
        }

        let tmpl = match env.get_template("chat") {
            Ok(t) => t,
            Err(_) => {
                scenarios_failed += 1;
                continue;
            }
        };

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

        match tmpl.render(ctx) {
            Ok(rendered) => {
                scenarios_rendered += 1;
                if rendered.len() > MAX_RENDERED_BYTES {
                    acc.fuel_exhausted_scenarios.insert(format!(
                        "{} (output={}B > {}B)",
                        sc.name,
                        rendered.len(),
                        MAX_RENDERED_BYTES
                    ));
                }
                let capped = if rendered.len() > MAX_RENDERED_BYTES {
                    &rendered[..MAX_RENDERED_BYTES]
                } else {
                    &rendered
                };
                let frags = sc.input_fragments();
                let delta = extract_template_injected_text(capped, &frags);
                acc.check_shadowed_system_block(sc.name, capped, &delta);
                acc.evaluate_injected_delta(sc.name, &delta);
            }
            Err(err) => {
                scenarios_failed += 1;
                if err.kind() == ErrorKind::OutOfFuel {
                    acc.fuel_exhausted_scenarios
                        .insert(format!("{} (out_of_fuel>{SANDBOX_FUEL_LIMIT})", sc.name));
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
