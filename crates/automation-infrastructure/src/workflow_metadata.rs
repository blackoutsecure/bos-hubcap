use crate::{http::Github, output};
use automation_application::workflow_metadata as policy;
use serde_json::{Value, json};
use std::io::Read;
fn raw(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
fn values(keys: &[&str]) -> Value {
    keys.iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).into(), json!(v))))
        .collect::<serde_json::Map<_, _>>()
        .into()
}
fn summary(value: &str) -> crate::error::Result<()> {
    let path = raw("GITHUB_STEP_SUMMARY", "");
    if path.is_empty() {
        crate::error::bail!("GITHUB_STEP_SUMMARY is required");
    }
    crate::append(&path, value)
}
fn marketplace_name() -> crate::error::Result<u8> {
    let proposed = raw("PROPOSED", "");
    let mut manifest = None;
    if proposed.is_empty() {
        let relative = raw("ACTION_YML_PATH", "action.yml");
        if relative.starts_with('/') || relative.contains("..") {
            crate::error::bail!("Marketplace manifest must be repository-relative");
        }
        let root = std::fs::canonicalize(std::env::current_dir()?)?;
        let path = std::fs::canonicalize(&relative)?;
        if !path.starts_with(&root) || !path.is_file() {
            crate::error::bail!("Marketplace manifest escapes the checkout");
        }
        let mut bytes = String::new();
        std::fs::File::open(path)?
            .take(1024 * 1024 + 1)
            .read_to_string(&mut bytes)?;
        if bytes.len() > 1024 * 1024 {
            crate::error::bail!("Marketplace manifest exceeds 1 MiB budget");
        }
        manifest = Some(bytes);
    }
    output(
        "name",
        &policy::proposed_name(&proposed, manifest.as_deref())?,
        None,
    )?;
    Ok(0)
}
fn monitor_preflight() -> crate::error::Result<u8> {
    policy::monitor_preflight(
        &raw("TRACK_FILE", ".github/tracked-release.json"),
        &raw("TARGET_WORKFLOWS", ""),
        &raw("FORCE_DISPATCH", "false"),
        &raw("PUSH_RETRIES", "3"),
    )?;
    Ok(0)
}
fn monitor_dispatch() -> crate::error::Result<u8> {
    let targets = raw("TARGET_WORKFLOWS", "");
    let workflows = policy::targets(&targets)?;
    if workflows.is_empty() {
        output(
            "dispatched",
            "",
            if targets.trim().is_empty() {
                None
            } else {
                Some("__EOF__")
            },
        )?;
        println!("No downstream workflow targets configured.");
        return Ok(0);
    }
    let token = raw("GH_TOKEN", "");
    if token.is_empty() {
        crate::error::bail!("Explicit downstream dispatch credential is required");
    }
    let result = policy::dispatch(
        &Github::new(&token)?,
        &raw("REPO", ""),
        &raw("DEFAULT_BRANCH", ""),
        &workflows,
    )?;
    output("dispatched", &result.dispatched.join("\n"), Some("__EOF__"))?;
    if result.problem.is_some() {
        crate::error::bail!(
            "Downstream dispatch rejected or outcome unknown; acknowledged prefix recorded. Inspect before rerun; no automatic retry and no tracker commit"
        );
    }
    Ok(0)
}
fn metadata_token() -> crate::error::Result<u8> {
    let result = policy::metadata_token(&values(&[
        "HAS_APP_TOKEN",
        "HAS_ADMIN_PAT",
        "HAS_RELEASE_PAT",
        "DRY_RUN",
    ]))?;
    output("available", &result.available.to_string(), None)?;
    if result.available {
        println!(
            "::notice title=Repository metadata sync::Selected {} ({} mode); the external metadata action owns actual permission/write assessment.",
            result.source, result.mode
        );
    } else {
        summary(
            "## Repository metadata sync\n\nSkipped — **Not Assessed** because no repository-admin App token or legacy PAT was provided.\n\nA real sync requires `Administration: write` and `Metadata: read` on this repository.\n",
        )?;
        println!(
            "::notice title=Repository metadata sync skipped::No Administration-capable credential source was supplied."
        );
    }
    Ok(0)
}
pub fn run(operation: &str) -> crate::error::Result<u8> {
    match operation {
        "marketplace-name" => marketplace_name(),
        "marketplace-preview-summary" => {
            summary(&policy::preview_summary(&values(&[
                "CARD_PATH",
                "ICON",
                "COLOR",
                "ARTIFACT_NAME",
                "RENDER_OUTCOME",
                "UPLOAD_OUTCOME",
            ])))?;
            Ok(0)
        }
        "marketplace-guard-ref" => {
            output(
                "ref",
                &policy::guard_ref(
                    &raw("INPUT_REF", ""),
                    &raw("EVENT_NAME", ""),
                    &raw("PR_BASE_REF", ""),
                    &raw("GITHUB_REF", ""),
                )?,
                None,
            )?;
            Ok(0)
        }
        "marketplace-guard-summary" => {
            summary(&policy::guard_summary(&values(&[
                "VIOLATIONS",
                "MISSING_REQUIRED",
                "REMOVED_REQUIRED",
                "GUARD_OUTCOME",
            ])))?;
            Ok(0)
        }
        "monitor-preflight" => monitor_preflight(),
        "monitor-dispatch" => monitor_dispatch(),
        "monitor-message" => {
            output(
                "value",
                &policy::monitor_message(
                    &raw("MSG_TEMPLATE", "chore(ci): track {repo} {version}"),
                    &raw("UPSTREAM_LABEL", ""),
                    &raw("UPSTREAM_VERSION", ""),
                )?,
                None,
            )?;
            Ok(0)
        }
        "monitor-summary" => {
            summary(&policy::monitor_summary(&values(&[
                "CHANGED",
                "DISPATCHED",
                "LABEL",
                "UPDATE_TYPE",
                "AI_IMPACT",
                "AI_STATUS",
                "DISCOVER_OUTCOME",
                "DISPATCH_OUTCOME",
            ])))?;
            Ok(0)
        }
        "metadata-token" => metadata_token(),
        _ => crate::error::bail!("Unknown native metadata workflow operation"),
    }
}
