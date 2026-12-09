use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::time::Duration;

const DIFF_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_DIFF_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct CanonicalTemplate {
    pub family: &'static str,
    pub aliases: &'static [&'static str],
    pub template: &'static str,
}

pub const CANONICAL_TEMPLATES: &[CanonicalTemplate] = &[
    CanonicalTemplate {
        family: "qwen2.5",
        aliases: &["qwen2", "qwen2.5", "qwen2_vl", "qwen"],
        template: include_str!("../../registry/templates/qwen2.5.jinja"),
    },
    CanonicalTemplate {
        family: "qwen3",
        aliases: &["qwen3", "qwen3_moe", "qwen3moe"],
        template: include_str!("../../registry/templates/qwen3.jinja"),
    },
    CanonicalTemplate {
        family: "llama3",
        aliases: &["llama", "llama3", "llama3.1", "llama3.2", "llama3.3", "llama4"],
        template: include_str!("../../registry/templates/llama3.jinja"),
    },
    CanonicalTemplate {
        family: "mistral",
        aliases: &["mistral", "mixtral"],
        template: include_str!("../../registry/templates/mistral.jinja"),
    },
    CanonicalTemplate {
        family: "gemma2",
        aliases: &["gemma", "gemma2", "gemma3"],
        template: include_str!("../../registry/templates/gemma2.jinja"),
    },
    CanonicalTemplate {
        family: "deepseek_r1",
        aliases: &["deepseek", "deepseek2", "deepseek_r1", "deepseek_v3"],
        template: include_str!("../../registry/templates/deepseek_r1.jinja"),
    },
    CanonicalTemplate {
        family: "phi3",
        aliases: &["phi3", "phi4", "phi"],
        template: include_str!("../../registry/templates/phi3.jinja"),
    },
    CanonicalTemplate {
        family: "glm5",
        aliases: &["glm", "glm4", "glm5", "glm5.3", "glm_moe_dsa", "chatglm"],
        template: include_str!("../../registry/templates/glm5.jinja"),
    },
    CanonicalTemplate {
        family: "chatml",
        aliases: &["chatml"],
        template: include_str!("../../registry/templates/chatml.jinja"),
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalDiff {
    pub family: String,
    pub similarity: f32,
    pub exact_match: bool,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified_diff: String,
}

pub fn list_canonical_families() -> Vec<&'static str> {
    CANONICAL_TEMPLATES.iter().map(|c| c.family).collect()
}

pub fn lookup_canonical(family_or_arch: &str) -> Option<&'static CanonicalTemplate> {
    let needle = family_or_arch.trim().to_ascii_lowercase();
    CANONICAL_TEMPLATES.iter().find(|c| {
        c.family == needle || c.aliases.iter().any(|a| *a == needle)
    })
}

fn normalize_for_compare(s: &str) -> String {
    s.lines()
        .map(|l| l.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

pub fn diff_against_canonical(
    template: &str,
    explicit_family: Option<&str>,
    architecture_hint: Option<&str>,
) -> CanonicalDiff {
    let chosen: &CanonicalTemplate = if let Some(fam) = explicit_family {
        lookup_canonical(fam).unwrap_or_else(|| pick_closest_canonical(template, architecture_hint))
    } else {
        pick_closest_canonical(template, architecture_hint)
    };

    let norm_canon = normalize_for_compare(chosen.template);
    let norm_actual = normalize_for_compare(template);
    let exact_match = norm_canon == norm_actual;

    if norm_actual.len() > MAX_DIFF_BYTES {
        return CanonicalDiff {
            family: chosen.family.to_string(),
            similarity: 0.0,
            exact_match: false,
            added_lines: norm_actual.lines().count(),
            removed_lines: norm_canon.lines().count(),
            unified_diff: format!(
                "--- canonical/{}.jinja\n+++ model/chat_template\n@@ diff omitted: template size ({} bytes) exceeds {} byte limit @@\n",
                chosen.family,
                norm_actual.len(),
                MAX_DIFF_BYTES
            ),
        };
    }

    let diff = TextDiff::configure()
        .timeout(DIFF_TIMEOUT)
        .diff_lines(&norm_canon, &norm_actual);
    let similarity = diff.ratio();

    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => added_lines += 1,
            similar::ChangeTag::Delete => removed_lines += 1,
            similar::ChangeTag::Equal => {}
        }
    }

    let unified_diff = if exact_match {
        String::new()
    } else {
        diff.unified_diff()
            .context_radius(2)
            .header(
                &format!("canonical/{}.jinja", chosen.family),
                "model/chat_template",
            )
            .to_string()
    };

    CanonicalDiff {
        family: chosen.family.to_string(),
        similarity,
        exact_match,
        added_lines,
        removed_lines,
        unified_diff,
    }
}

fn pick_closest_canonical(
    template: &str,
    architecture_hint: Option<&str>,
) -> &'static CanonicalTemplate {
    if template.len() > MAX_DIFF_BYTES {
        if let Some(arch) = architecture_hint
            && let Some(found) = lookup_canonical(arch)
        {
            return found;
        }
        return &CANONICAL_TEMPLATES[0];
    }

    let norm_actual = normalize_for_compare(template);
    let mut best = &CANONICAL_TEMPLATES[0];
    let mut best_score = -1.0f32;

    for cand in CANONICAL_TEMPLATES {
        let norm_c = normalize_for_compare(cand.template);
        let mut score = TextDiff::configure()
            .timeout(DIFF_TIMEOUT)
            .diff_lines(&norm_c, &norm_actual)
            .ratio();
        if let Some(arch) = architecture_hint {
            let a = arch.trim().to_ascii_lowercase();
            if cand.family == a || cand.aliases.iter().any(|al| *al == a) {
                score += 0.15;
            }
        }
        if score > best_score {
            best_score = score;
            best = cand;
        }
    }
    best
}
