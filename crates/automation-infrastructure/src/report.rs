use crate::{env, flag, output, write};
use automation_application::report::{self, ReportInput};
use chrono::{Datelike, Utc};
use serde_json::{Value, json};

pub fn run() -> crate::error::Result<u8> {
    let parse = |name: &str, default: Value| -> crate::error::Result<Value> {
        let raw = env(name, "");
        if raw.trim().is_empty() {
            Ok(default)
        } else {
            serde_json::from_str(&raw)
                .map_err(|_| crate::error::message!("{name} must be valid JSON"))
        }
    };
    let server = env("GITHUB_SERVER_URL", "https://github.com")
        .trim_end_matches('/')
        .to_owned();
    let repo = env("GITHUB_REPOSITORY", "unknown/repository");
    let run = env("GITHUB_RUN_ID", "");
    let sha = env("GITHUB_SHA", "");
    let now = Utc::now();
    let title = env("REPORT_TITLE", "");
    let report = match report::render(ReportInput {
        title: title.clone(),
        findings: parse("REPORT_FINDINGS", json!([]))?,
        groups: parse("REPORT_GROUPS", json!({}))?,
        context: parse("REPORT_CONTEXT_ROWS", json!([]))?,
        policy: parse(
            "REPORT_AUTOMATION_POLICY",
            json!({"recommendation_action":"notify","release_action":"notify","promotion_action":"notify","scorecard_action":"notify","allow_auto_merge":false}),
        )?,
        subject: env("REPORT_SUBJECT", ""),
        fail_on: env("REPORT_FAIL_ON", "fail").to_lowercase(),
        footer: env("REPORT_FOOTER", ""),
        brand_name: env("REPORT_BRAND_NAME", "Blackout Secure"),
        brand_url: env("REPORT_BRAND_URL", "https://blackoutsecure.app"),
        license: env("REPORT_LICENSE_NOTICE", "Apache License 2.0"),
        want_policy: flag("REPORT_ENABLE_AUTOMATION_POLICY", true),
        redact_sensitive: flag("REPORT_REDACT_SENSITIVE", true),
        placeholder: env("REPORT_REDACTION_PLACEHOLDER", "***"),
        generated: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
        year: now.year(),
        repository: repo.clone(),
        run_url: if run.is_empty() {
            String::new()
        } else {
            format!("{server}/{repo}/actions/runs/{run}")
        },
        commit_url: if sha.is_empty() {
            String::new()
        } else {
            format!("{server}/{repo}/commit/{sha}")
        },
        reference: env("GITHUB_REF_NAME", &env("GITHUB_REF", "unknown")),
    }) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("::error title=Job report::{}", report::annotation(&e.0));
            return Ok(1);
        }
    };
    let mut html_value = String::new();
    let mut pdf_value = String::new();
    let mut pdf_status = "disabled";
    if flag("REPORT_ENABLE_HTML", true) || flag("REPORT_ENABLE_PDF", false) {
        html_value = env("REPORT_HTML_PATH", "blackout-secure-report.html");
        write(&html_value, &report.html)?;
    }
    if flag("REPORT_ENABLE_PDF", false) {
        pdf_status = "unavailable";
        let pdf_path = env("REPORT_PDF_PATH", "blackout-secure-report.pdf");
        let browser_profile = tempfile::tempdir()?;
        for engine in [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
        ] {
            let Some(engine) = std::env::var_os("PATH").and_then(|path| {
                std::env::split_paths(&path)
                    .map(|p| p.join(engine))
                    .find(|p| p.is_file())
            }) else {
                continue;
            };
            let mut process = std::process::Command::new(engine);
            process.env_clear();
            for name in ["PATH", "HOME", "TMPDIR", "SYSTEMROOT"] {
                if let Ok(value) = std::env::var(name) {
                    process.env(name, value);
                }
            }
            process
                .args([
                    "--headless",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--host-resolver-rules=MAP * ~NOTFOUND",
                    &format!("--user-data-dir={}", browser_profile.path().display()),
                    &format!("--print-to-pdf={pdf_path}"),
                ])
                .arg(std::fs::canonicalize(&html_value)?);
            let result = crate::capture(
                &mut process,
                "PDF export",
                std::time::Duration::from_secs(60),
                None,
            );
            match result {
                Ok(result) if result.success && std::path::Path::new(&pdf_path).is_file() => {
                    pdf_value = pdf_path;
                    pdf_status = "generated";
                    break;
                }
                _ => break,
            }
        }
        if pdf_status == "unavailable" {
            println!(
                "::notice title=PDF export unavailable::HTML report generated; PDF export unavailable."
            );
        }
    }
    let summary = env("GITHUB_STEP_SUMMARY", "");
    if flag("REPORT_ENABLE_SUMMARY", true) && !summary.is_empty() {
        write(summary, &report.markdown)?;
    }
    let mut json_value = String::new();
    if flag("REPORT_ENABLE_JSON", false) {
        json_value = env("REPORT_JSON_PATH", "blackout-secure-report.json");
        write(
            &json_value,
            &(serde_json::to_string_pretty(&report.json)? + "\n"),
        )?;
    }
    if flag("REPORT_ENABLE_ANNOTATIONS", true) {
        for f in &report.findings {
            let kind = match f.severity {
                automation_domain::Severity::Fail => "error",
                automation_domain::Severity::Warn => "warning",
                _ => continue,
            };
            let clean_title = if flag("REPORT_REDACT_SENSITIVE", true) {
                report::redact(&title, &env("REPORT_REDACTION_PLACEHOLDER", "***"))
            } else {
                title.clone()
            };
            println!(
                "::{kind} title={}::{}",
                report::annotation(&clean_title),
                report::annotation(&format!(
                    "{} {}: {} — {}",
                    f.id, f.control, f.evidence, f.remediation
                ))
            );
        }
    }
    for (key, value) in [
        ("outcome", report.outcome.to_owned()),
        ("verdict", report.verdict.to_owned()),
        ("passes", report.counts.pass.to_string()),
        ("warns", report.counts.warn.to_string()),
        ("fails", report.counts.fail.to_string()),
        ("skips", report.counts.skip.to_string()),
        ("total", report.findings.len().to_string()),
        ("html_path", html_value),
        ("pdf_path", pdf_value),
        ("pdf_status", pdf_status.into()),
        ("json_path", json_value),
    ] {
        output(key, &value, None)?;
    }
    Ok(u8::from(report.enforce_failure))
}
