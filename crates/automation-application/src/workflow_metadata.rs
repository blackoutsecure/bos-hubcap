use crate::{JsonHttp, Result, workflow_runtime::value};
use automation_domain::PolicyError;
use serde_json::{Value, json};
use std::collections::BTreeSet;
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn proposed_name(explicit: &str, manifest: Option<&str>) -> Result<String> {
    let name = if !explicit.is_empty() {
        explicit.to_owned()
    } else {
        let line = manifest
            .ok_or_else(|| error("Marketplace action manifest is missing"))?
            .split('\n')
            .find_map(|line| line.strip_prefix("name:"))
            .ok_or_else(|| error("No top-level Marketplace action name was found"))?;
        let mut name = line.trim_start_matches(char::is_whitespace);
        if name.starts_with(['\'', '"']) {
            name = &name[1..];
        }
        let trimmed = name.trim_end_matches(char::is_whitespace);
        if trimmed.ends_with(['\'', '"']) {
            name = &trimmed[..trimmed.len() - 1];
        }
        name.to_owned()
    };
    if name.is_empty() || name.contains(['\n', '\r']) {
        return Err(error(
            "Marketplace proposed name must be nonempty and single-line",
        ));
    }
    Ok(name)
}
pub fn guard_ref(explicit: &str, event: &str, base: &str, reference: &str) -> Result<String> {
    let reference = if !explicit.is_empty() {
        explicit
    } else if event == "pull_request_target" && !base.is_empty() {
        base
    } else {
        reference
    };
    if reference.is_empty() || reference.starts_with('-') || reference.contains(['\r', '\n']) {
        return Err(error(
            "Marketplace base checkout context is missing or malformed",
        ));
    }
    Ok(reference.into())
}
fn cell(input: &Value, key: &str, default: &str) -> String {
    crate::report::cell(&value(input, key, default))
}
fn fenced(value: &str) -> String {
    crate::report::redact(value, "***").replace("```", "\\`\\`\\`")
}
pub fn guard_summary(input: &Value) -> String {
    let lists = [
        (
            "VIOLATIONS",
            "Blocked paths present / added",
            "Move CI workflows to the source branch and use `release-promote.yml` to publish a workflow-free default branch.",
        ),
        (
            "MISSING_REQUIRED",
            "Required paths missing from protected branch",
            "Add these on the source branch and enable the appropriate include toggle for promotion.",
        ),
        (
            "REMOVED_REQUIRED",
            "Required paths deleted by this PR",
            "Restore the file, or explicitly update required_paths if intentional.",
        ),
    ];
    let violation = lists
        .iter()
        .any(|(key, _, _)| !value(input, key, "").is_empty());
    let mut result = format!(
        "## Marketplace repo guard\n\n**Status:** {}\n",
        if violation {
            "FAIL."
        } else if value(input, "GUARD_OUTCOME", "") == "success" {
            "OK — no violations."
        } else {
            "Not Assessed — guard failed, skipped or returned no known outcome."
        }
    );
    for (key, title, advice) in lists {
        let paths = value(input, key, "");
        if !paths.is_empty() {
            result.push_str(&format!(
                "\n### {title}\n\n```\n{}\n```\n\n{advice}\n",
                fenced(&paths)
            ));
        }
    }
    result
}
pub fn preview_summary(input: &Value) -> String {
    let assessed = value(input, "RENDER_OUTCOME", "") == "success"
        && value(input, "UPLOAD_OUTCOME", "") == "success";
    format!(
        "## Marketplace branding preview\n\n| Field | Value |\n|-------|-------|\n| Icon | `{}` |\n| Color | `{}` |\n| Artifact | `{}` (download via the run's **Artifacts** section) |\n| Outcome | {} |\n",
        cell(input, "ICON", "?"),
        cell(input, "COLOR", "?"),
        cell(input, "ARTIFACT_NAME", ""),
        if assessed {
            "render/upload acknowledged"
        } else {
            "Not Assessed; no preview/upload success inferred"
        }
    )
}
pub fn targets(value: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let shape = regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml$").unwrap();
    for line in value
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        if !shape.is_match(line) || !seen.insert(line) {
            return Err(error(
                "Downstream workflow targets must be unique simple .yml/.yaml basenames",
            ));
        }
        result.push(line.into());
    }
    if result.len() > 100 {
        return Err(error("Downstream workflow target count exceeds 100"));
    }
    Ok(result)
}
pub fn monitor_preflight(
    track: &str,
    workflows: &str,
    force: &str,
    retries: &str,
) -> Result<Vec<String>> {
    if track.is_empty()
        || track.starts_with(['/', ':'])
        || track.contains("..")
        || track.chars().any(char::is_whitespace)
        || track.contains(['*', '?', '['])
    {
        return Err(error(
            "Upstream tracker must be a nonempty literal repository-relative path",
        ));
    }
    crate::delivery_files::boolean(force)?;
    crate::scanner_admission::bounded_integer(retries, 1, 10)?;
    targets(workflows)
}
pub struct Dispatch {
    pub dispatched: Vec<String>,
    pub problem: Option<&'static str>,
}
pub fn dispatch(
    http: &impl JsonHttp,
    repo: &str,
    branch: &str,
    workflows: &[String],
) -> Result<Dispatch> {
    if !regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
        .unwrap()
        .is_match(repo)
        || branch.is_empty()
        || branch.contains(['\r', '\n'])
    {
        return Err(error(
            "Downstream dispatch requires explicit repository and default-branch context",
        ));
    }
    targets(&workflows.join("\n"))?;
    let mut result = Dispatch {
        dispatched: Vec::new(),
        problem: None,
    };
    for workflow in workflows {
        let segment = url::form_urlencoded::byte_serialize(workflow.as_bytes()).collect::<String>();
        match http.request(
            "POST",
            &format!("/repos/{repo}/actions/workflows/{segment}/dispatches"),
            Some(&json!({"ref":branch})),
        ) {
            Ok(response) if response.status == 204 => result.dispatched.push(workflow.clone()),
            Ok(response) => {
                result.problem = Some(if (400..500).contains(&response.status) {
                    "rejected"
                } else {
                    "unknown"
                });
                break;
            }
            Err(_) => {
                result.problem = Some("unknown");
                break;
            }
        }
    }
    Ok(result)
}
pub fn monitor_message(template: &str, label: &str, version: &str) -> Result<String> {
    if label.is_empty() || version.is_empty() {
        return Err(error(
            "Canonical watcher label/version is missing; no tracker commit message produced",
        ));
    }
    let message = template
        .replace("{repo}", label)
        .replace("{version}", version);
    if message.is_empty() || message.contains(['\n', '\r']) {
        return Err(error(
            "Tracking commit message must be nonempty and single-line",
        ));
    }
    Ok(message)
}
pub fn monitor_summary(input: &Value) -> String {
    let changed = value(input, "CHANGED", "");
    let known = value(input, "DISCOVER_OUTCOME", "") == "success"
        && ["true", "false"].contains(&changed.as_str());
    let mut result = format!(
        "## Upstream Release Monitor — wrapper\n\n| Field | Value |\n|-------|-------|\n| Changed | `{}` |\n",
        if known {
            changed
        } else {
            "unknown — Not Assessed".into()
        }
    );
    for (key, label) in [("LABEL", "Upstream"), ("UPDATE_TYPE", "Update type")] {
        let v = value(input, key, "");
        if !v.is_empty() && v != "none" {
            result.push_str(&format!("| {label} | `{}` |\n", crate::report::cell(&v)));
        }
    }
    let impact = value(input, "AI_IMPACT", "");
    if !impact.is_empty() && impact != "unknown" {
        result.push_str(&format!(
            "| AI impact | `{}` ({}) |\n",
            crate::report::cell(&impact),
            cell(input, "AI_STATUS", "unavailable")
        ));
    }
    let dispatched = value(input, "DISPATCHED", "");
    result.push_str(&format!(
        "| Dispatched | {} |\n",
        if dispatched.is_empty() {
            "_(none acknowledged)_".into()
        } else {
            format!("`{}`", crate::report::cell(&dispatched.replace('\n', " ")))
        }
    ));
    if !["success", "skipped"].contains(&value(input, "DISPATCH_OUTCOME", "unknown").as_str()) {
        result.push_str("| Dispatch outcome | Not Assessed or partially acknowledged; inspect before rerun; no automatic retry |\n");
    }
    result
}
pub struct TokenSelection {
    pub available: bool,
    pub source: &'static str,
    pub mode: &'static str,
}
pub fn metadata_token(input: &Value) -> Result<TokenSelection> {
    let flag = |name: &str| crate::delivery_files::boolean(&value(input, name, "false"));
    let app = flag("HAS_APP_TOKEN")?;
    let admin = flag("HAS_ADMIN_PAT")?;
    let release = flag("HAS_RELEASE_PAT")?;
    let dry = flag("DRY_RUN")?;
    let source = if app {
        "GATEWALL_APP"
    } else if admin {
        "REPO_ADMIN_PAT"
    } else if release {
        "RELEASE_PAT"
    } else if dry {
        "GITHUB_TOKEN"
    } else {
        "none"
    };
    Ok(TokenSelection {
        available: source != "none",
        source,
        mode: if dry { "dry-run" } else { "write" },
    })
}
