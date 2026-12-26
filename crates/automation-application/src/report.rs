//! Report normalization and rendering, before any file/annotation publication.
use crate::{
    Result,
    value::{fallback, text},
};
use automation_domain::{Counts, Finding, PolicyError, Severity};
use regex::{Captures, Regex};
use serde_json::{Value, json};

pub fn redact(input: &str, placeholder: &str) -> String {
    let placeholder = if placeholder.trim().is_empty() {
        "***"
    } else {
        placeholder
    };
    let mut value = input.to_owned();
    for pattern in [
        r"(?s)-----BEGIN[A-Z ]*PRIVATE KEY-----.*?-----END[A-Z ]*PRIVATE KEY-----",
        r"\bgh[pousr]_[A-Za-z0-9]{20,255}\b",
        r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b",
        r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        r"\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b",
        r"\bsk-[A-Za-z0-9_-]{20,}\b",
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    ] {
        value = Regex::new(pattern)
            .unwrap()
            .replace_all(&value, |_: &Captures<'_>| placeholder.to_owned())
            .into_owned();
    }
    value = Regex::new(r"://([^/\s:@]+):([^/\s@]+)@")
        .unwrap()
        .replace_all(&value, |c: &Captures| {
            format!("://{}:{placeholder}@", &c[1])
        })
        .into_owned();
    value = Regex::new(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})")
        .unwrap()
        .replace_all(&value, |c: &Captures| format!("{} {placeholder}", &c[1]))
        .into_owned();
    Regex::new(r#"(?i)\b(authorization|api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|password|passwd|passphrase|token|secret)\b(\s*[:=]\s*)("[^"\n]+"|'[^'\n]+'|[^\s,;)\]}]+)"#).unwrap()
        .replace_all(&value,|c:&Captures| {
            let v=c[3].trim().to_lowercase();
            if ["bearer","basic","token"].contains(&v.as_str()) || c[3].trim()==placeholder {c[0].to_owned()}
            else {format!("{}{placeholder}",format_args!("{}{}",&c[1],&c[2]))}
        }).into_owned()
}
pub fn cell(v: &str) -> String {
    let value = v
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|");
    if value.is_empty() {
        "—".into()
    } else {
        value
    }
}
pub fn esc(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
/// Workflow command escaping is distinct from HTML/Markdown escaping.
pub fn annotation(v: &str) -> String {
    v.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

pub struct ReportInput {
    pub title: String,
    pub findings: Value,
    pub groups: Value,
    pub context: Value,
    pub policy: Value,
    pub subject: String,
    pub fail_on: String,
    pub footer: String,
    pub brand_name: String,
    pub brand_url: String,
    pub license: String,
    pub want_policy: bool,
    pub redact_sensitive: bool,
    pub placeholder: String,
    pub generated: String,
    pub year: i32,
    pub repository: String,
    pub run_url: String,
    pub commit_url: String,
    pub reference: String,
}
pub struct Report {
    pub markdown: String,
    pub html: String,
    pub json: Value,
    pub counts: Counts,
    pub findings: Vec<Finding>,
    pub outcome: &'static str,
    pub verdict: &'static str,
    pub enforce_failure: bool,
}
pub fn render(mut input: ReportInput) -> Result<Report> {
    if input.title.trim().is_empty() {
        return Err(PolicyError("title is required.".into()));
    }
    if !["fail", "warn", "never"].contains(&input.fail_on.as_str()) {
        return Err(PolicyError("fail_on must be fail, warn, or never.".into()));
    }
    let raw = input
        .findings
        .as_array()
        .ok_or_else(|| PolicyError("findings must be a JSON list.".into()))?;
    let groups = input
        .groups
        .as_object()
        .ok_or_else(|| PolicyError("groups must be a JSON dict.".into()))?;
    let context = input
        .context
        .as_array()
        .ok_or_else(|| PolicyError("context_rows must be a JSON list.".into()))?;
    if !input.policy.is_object() {
        return Err(PolicyError("automation_policy must be a JSON dict.".into()));
    }
    for key in [
        "recommendation_action",
        "release_action",
        "promotion_action",
        "scorecard_action",
    ] {
        if !["notify", "draft_pr", "pr", "auto_merge"]
            .iter()
            .any(|a| input.policy.get(key).unwrap_or(&json!("notify")) == a)
        {
            return Err(PolicyError(format!(
                "automation_policy.{key} must be one of ['auto_merge', 'draft_pr', 'notify', 'pr']."
            )));
        }
    }
    if input.policy["allow_auto_merge"] != true {
        input.policy["allow_auto_merge"] = json!(false);
    }
    let clean = |v: &str| {
        if input.redact_sensitive {
            redact(v, &input.placeholder)
        } else {
            v.to_owned()
        }
    };
    let mut findings = vec![];
    for (i, item) in raw.iter().enumerate() {
        if !item.is_object() {
            return Err(PolicyError(format!("findings[{i}] must be an object.")));
        }
        let severity = fallback(&item["severity"], "").to_lowercase();
        let severity = Severity::ALL.into_iter().find(|s| s.key()==severity).ok_or_else(|| PolicyError(format!("findings[{i}].severity must be pass, warn, fail, skip, not_applicable, or disabled.")))?;
        findings.push(Finding {
            id: clean(&fallback(&item["id"], &format!("BR{:03}", i + 1))),
            severity,
            control: clean(&fallback(&item["control"], "—")),
            evidence: clean(&fallback(&item["evidence"], "—")),
            remediation: clean(&fallback(&item["remediation"], "—")),
            group: clean(&fallback(&item["group"], "")),
        });
    }
    let counts = Counts::from_findings(&findings);
    let (outcome, verdict, detail) = counts.outcome();
    let mut actions = vec![];
    if counts.fail > 0 {
        actions.push("Correct the High findings before merging or releasing.");
    }
    if counts.warn > 0 {
        actions.push("Review the Warning findings during the next maintenance pass.");
    }
    if counts.skip > 0 {
        actions
            .push("Supply required credentials or enable skipped gates to obtain full coverage.");
    }
    if counts.fail + counts.warn + counts.skip == 0 {
        actions.push("Maintain the current configuration; no changes are needed.");
    } else {
        actions.push("Re-run after remediation or configuration changes.");
    }
    let mut ordered = vec![];
    for (key, meta) in groups {
        if !meta.is_object() {
            return Err(PolicyError(format!("groups.{key} must be an object.")));
        }
        ordered.push((
            clean(key),
            clean(&fallback(&meta["title"], key)),
            clean(&fallback(&meta["blurb"], "")),
        ));
    }
    let declared = ordered
        .iter()
        .map(|(k, _, _)| k.clone())
        .collect::<Vec<_>>();
    if findings.iter().any(|f| !declared.contains(&f.group)) {
        ordered.push((
            "".into(),
            if declared.is_empty() {
                "Findings"
            } else {
                "Other findings"
            }
            .into(),
            "".into(),
        ));
    }
    let context = context
        .iter()
        .filter(|row| row.is_object() && row["include"] != false)
        .filter(|row| {
            !row["value"].is_null()
                && !["", "(none)", "(unset)", "n/a", "not configured"]
                    .contains(&text(&row["value"]).trim().to_lowercase().as_str())
        })
        .map(|row| {
            (
                clean(&fallback(&row["label"], "")),
                clean(&text(&row["value"])),
                clean(&fallback(&row["meaning"], "")),
            )
        })
        .collect::<Vec<_>>();
    let title = clean(input.title.trim());
    let brand = clean(input.brand_name.trim());
    let brand_url = clean(input.brand_url.trim());
    let footer = clean(input.footer.trim());
    let parts = Severity::ALL
        .into_iter()
        .filter(|s| counts.get(*s) > 0)
        .map(|s| format!("{} {}", counts.get(s), s.label().to_lowercase()))
        .collect::<Vec<_>>();
    let total = if parts.is_empty() {
        "no findings".into()
    } else {
        parts.join(" · ")
    };
    let mut md = format!(
        "# {title}\n\n**Provided by [{brand}]({brand_url})**\n\n## Executive summary\n\n**Verdict:** {verdict}\n\n{detail}\n\n**Totals:** {total}\n\n"
    );
    let mut html_counts = String::new();
    for (heading, severities) in [
        (
            "Requires attention",
            vec![Severity::Fail, Severity::Warn, Severity::Skip],
        ),
        ("Controls satisfied", vec![Severity::Pass]),
        (
            "Out of scope",
            vec![Severity::NotApplicable, Severity::Disabled],
        ),
    ] {
        if severities.iter().any(|s| counts.get(*s) > 0) {
            md.push_str(&format!(
                "### {heading}\n\n| Status | Count | Meaning |\n| ------ | ----- | ------- |\n"
            ));
            for severity in severities.into_iter().filter(|s| counts.get(*s) > 0) {
                md.push_str(&format!(
                    "| {} | {} | {} |\n",
                    severity.label(),
                    counts.get(severity),
                    severity.meaning()
                ));
            }
            md.push('\n');
        }
    }
    for s in Severity::ALL.into_iter().filter(|s| counts.get(*s) > 0) {
        html_counts.push_str(&format!(
            "<tr><th>{}</th><td>{}</td><td>{}</td></tr>",
            esc(s.label()),
            counts.get(s),
            esc(s.meaning())
        ));
    }
    let mut html_context = String::new();
    if !context.is_empty() {
        md.push_str("## Configuration used\n\n| Setting | Value | What it means |\n| ------- | ----- | ------------- |\n");
        html_context.push_str("<section><h2>Configuration used</h2><table><thead><tr><th>Setting</th><th>Value</th><th>What it means</th></tr></thead><tbody>");
        for (label, value, meaning) in context {
            md.push_str(&format!(
                "| {} | `{}` | {} |\n",
                cell(&label),
                cell(&value),
                cell(&meaning)
            ));
            html_context.push_str(&format!(
                "<tr><th>{}</th><td><code>{}</code></td><td>{}</td></tr>",
                esc(&label),
                esc(&value),
                esc(&meaning)
            ));
        }
        md.push('\n');
        html_context.push_str("</tbody></table></section>");
    }
    if input.want_policy {
        md.push_str(
            "## Automation policy\n\n| Area | Action | Meaning |\n| ---- | ------ | ------- |\n",
        );
        html_context.push_str("<section><h2>Automation policy</h2><table><thead><tr><th>Area</th><th>Action</th><th>Meaning</th></tr></thead><tbody>");
        for (area, key, meaning) in [
            (
                "Recommendations",
                "recommendation_action",
                "AI recommendations remain advisory unless an explicit PR mode is configured.",
            ),
            (
                "Releases",
                "release_action",
                "Release actions require their configured approval workflow.",
            ),
            (
                "Promotion",
                "promotion_action",
                "Branch promotion is not automatic from this report.",
            ),
            (
                "Scorecard",
                "scorecard_action",
                "Scorecard findings are advisory unless a validated remediation PR exists.",
            ),
            (
                "Auto-merge",
                "allow_auto_merge",
                "Auto-merge is disabled unless explicitly enabled by a protected workflow.",
            ),
        ] {
            let value = if key == "allow_auto_merge" {
                input.policy[key].to_string()
            } else {
                fallback(input.policy.get(key).unwrap_or(&json!("notify")), "notify")
            };
            md.push_str(&format!("| {area} | `{}` | {meaning} |\n", cell(&value)));
            html_context.push_str(&format!(
                "<tr><th>{area}</th><td><code>{}</code></td><td>{meaning}</td></tr>",
                esc(&value)
            ));
        }
        md.push('\n');
        html_context.push_str("</tbody></table></section>");
    }
    md.push_str("## Recommended Actions\n\n");
    for action in &actions {
        md.push_str(&format!("- {action}\n"));
    }
    md.push_str("\n## Detailed Findings\n\n");
    let mut html_findings = String::new();
    for (key, title, blurb) in ordered {
        let rows = findings
            .iter()
            .filter(|f| {
                if key.is_empty() {
                    !declared.contains(&f.group)
                } else {
                    f.group == key
                }
            })
            .collect::<Vec<_>>();
        if rows.is_empty() {
            continue;
        }
        md.push_str(&format!("### {title}\n"));
        if !blurb.is_empty() {
            md.push_str(&format!("_{blurb}_\n\n"));
        }
        md.push_str("| Rule | Severity | Control | Evidence | Recommended remediation |\n| ---- | -------- | ------- | -------- | ----------------------- |\n");
        html_findings.push_str(&format!("<h3>{}</h3>", esc(&title)));
        if !blurb.is_empty() {
            html_findings.push_str(&format!("<p class='blurb'>{}</p>", esc(&blurb)));
        }
        html_findings.push_str("<table><thead><tr><th>Rule</th><th>Severity</th><th>Control</th><th>Evidence</th><th>Recommended remediation</th></tr></thead><tbody>");
        for f in rows {
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} |\n",
                cell(&f.id),
                f.severity.label(),
                cell(&f.control),
                cell(&f.evidence),
                cell(&f.remediation)
            ));
            html_findings.push_str(&format!("<tr class='severity-{}'><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",f.severity.key(),esc(&f.id),esc(f.severity.label()),esc(&f.control),esc(&f.evidence),esc(&f.remediation)));
        }
        md.push('\n');
        html_findings.push_str("</tbody></table>");
    }
    if !footer.is_empty() {
        md.push_str(&format!("---\n\n_{footer}_\n\n"));
    }
    if html_findings.is_empty() {
        html_findings = "<p>No findings were emitted.</p>".into();
    }
    let html = format!(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{} | {}</title><style>{}</style></head><body><div class='page'><header><div class='eyebrow'>{} · Audit Report</div><h1>{}</h1><p>Generated {} · {} · Ref {}</p><p><a href='{}'>Actions run</a> · <a href='{}'>Commit</a></p></header><main><section><h2>Executive summary</h2><p><strong>{verdict}</strong></p><p>{detail}</p><p><strong>Totals:</strong> {}</p><table><thead><tr><th>Severity</th><th>Count</th><th>Meaning</th></tr></thead><tbody>{html_counts}</tbody></table></section>{html_context}<section><h2>Recommended actions</h2><ol>{}</ol></section><section><h2>Detailed findings</h2>{html_findings}</section><aside class='disclaimer'><strong>Open-source report notice.</strong> This report is operational guidance, not a security certification, legal opinion, warranty, or substitute for qualified human review. It reflects only the evidence available at generation time.</aside></main><footer><strong>{}</strong> · <a href='{}'>{}</a> · Copyright © 2025–{} {} · {}<br>{}</footer></div></body></html>",
        esc(&title),
        esc(&brand),
        include_str!("report.css"),
        esc(&brand),
        esc(&title),
        esc(&input.generated),
        esc(&input.repository),
        esc(&input.reference),
        esc(&input.run_url),
        esc(&input.commit_url),
        esc(&total),
        actions
            .iter()
            .map(|a| format!("<li>{}</li>", esc(a)))
            .collect::<String>(),
        esc(&brand),
        esc(&brand_url),
        esc(brand_url.split("://").last().unwrap_or(&brand_url)),
        input.year,
        esc(&brand),
        esc(&input.license),
        esc(&footer)
    );
    let json = json!({"title":title,"subject":clean(&input.subject),"outcome":outcome,"verdict":verdict,"counts":counts,
        "findings":findings,"generated":input.generated,"repository":clean(&input.repository),"run_url":input.run_url,"commit_url":input.commit_url});
    let enforce_failure = counts.exceeds(&input.fail_on);
    Ok(Report {
        markdown: md,
        html,
        json,
        counts,
        findings,
        outcome,
        verdict,
        enforce_failure,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masks_tokens_pem_url_and_assignments_without_erasing_scheme() {
        for sample in [
            "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "password: secret-value",
            "-----BEGIN RSA PRIVATE KEY-----\nsynthetic\n-----END RSA PRIVATE KEY-----",
        ] {
            assert!(!redact(sample, "***").contains("secret-value"));
            assert!(redact(sample, "***").contains("***"));
        }
        assert_eq!(
            redact(
                "https://user:password@example.invalid Bearer abcdefghijkl",
                "***"
            ),
            "https://user:***@example.invalid Bearer ***"
        );
        assert_eq!(
            redact("authorization: Bearer abcdefghijkl", "***"),
            "authorization: Bearer ***"
        );
    }
    #[test]
    fn escaping_cannot_emit_workflow_commands_or_html() {
        assert_eq!(annotation("a\n::error::b"), "a%0A%3A%3Aerror%3A%3Ab");
        assert_eq!(cell("a|b\nc"), "a\\|b c");
        assert_eq!(esc("<script>'\""), "&lt;script&gt;&#x27;&quot;");
    }
    #[test]
    fn skip_warn_outcome_does_not_trigger_warn_threshold() {
        let counts = Counts {
            skip: 1,
            ..Default::default()
        };
        assert_eq!(counts.outcome().0, "warn");
        assert!(!counts.exceeds("warn"));
        assert!(
            Counts {
                warn: 1,
                ..Default::default()
            }
            .exceeds("warn")
        );
    }
}
