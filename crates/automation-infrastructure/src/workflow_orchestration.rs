use crate::{container_git::Tools, error::Result, http::Github, output};
use automation_application::{Command, CommandRunner, workflow_orchestration as policy};
use serde_json::{Value, json};
use std::path::Path;
fn raw(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
fn values(keys: &[&str]) -> Value {
    keys.iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).into(), json!(v))))
        .collect::<serde_json::Map<_, _>>()
        .into()
}
fn relevance(should_run: bool, reason: &str) -> Result<u8> {
    output("should_run", &should_run.to_string(), None)?;
    println!(
        "::notice title=Path filter::{}",
        automation_application::report::annotation(reason)
    );
    Ok(0)
}
fn push_paths() -> Result<u8> {
    if raw("EVENT_NAME", "") != "push" {
        return relevance(
            true,
            "Non-push event; path relevance is not applicable, not an authorization grant.",
        );
    }
    let path = raw("CONFIG_PATH", ".github/bos-universal-config.json");
    if path.starts_with('/') || path.contains("..") {
        crate::error::bail!("Path relevance config must be repository-relative");
    }
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    if Path::new(&path).exists() && !std::fs::canonicalize(&path)?.starts_with(&root) {
        crate::error::bail!("Path relevance config escapes the checkout");
    }
    let config = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let Some(config) = config else {
        return relevance(
            true,
            "Config absent/unreadable; relevance Not Assessed. Continue to mandatory authorization/config validation, not a policy pass.",
        );
    };
    let patterns = match policy::configured_patterns(&config) {
        Ok(Some(patterns)) => patterns,
        Ok(None) => {
            return relevance(
                true,
                "No path allowlist; relevance Not Assessed. Preserve source run-all behavior, not an authorization pass.",
            );
        }
        Err(_) => {
            return relevance(
                true,
                "Path allowlist malformed; relevance Not Assessed. Never silently exclude source.",
            );
        }
    };
    let before = raw("BEFORE_SHA", "");
    let after = raw("AFTER_SHA", "");
    let sha = regex::Regex::new(r"^[0-9a-f]{40,64}$").unwrap();
    if !sha.is_match(&before) || before.bytes().all(|b| b == b'0') {
        return relevance(
            true,
            "No usable diff base; relevance Not Assessed, continuing strict downstream policy.",
        );
    }
    let tools = Tools(root);
    if !tools
        .run(
            &Command::Argv(vec![
                "git".into(),
                "cat-file".into(),
                "-e".into(),
                format!("{before}^{{commit}}"),
            ]),
            "Push diff base",
        )?
        .success
    {
        return relevance(
            true,
            "Diff base unavailable; relevance Not Assessed, not a successful coverage claim.",
        );
    }
    if !sha.is_match(&after) {
        crate::error::bail!("Current push SHA is Not Assessed");
    }
    let result = tools.run(
        &Command::Argv(vec![
            "git".into(),
            "diff".into(),
            "--name-only".into(),
            before,
            after,
        ]),
        "Push changed paths",
    )?;
    if !result.success {
        crate::error::bail!("Push changed-path diff failed; relevance Not Assessed");
    }
    let changed = result
        .stdout
        .lines()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if changed.len() > 100_000 {
        crate::error::bail!("Push changed-path inventory exceeds its budget");
    }
    match policy::path_matches(&patterns, &path, &changed) {
        Ok(true) => relevance(
            true,
            "A configured or controlling managed path matched; continue to strict downstream policy.",
        ),
        Ok(false) => relevance(
            false,
            "Known changed-path diff did not match configured/controlling paths; skip irrelevant run.",
        ),
        Err(_) => relevance(
            true,
            "Glob syntax not assessed; never silently exclude source or claim policy passed.",
        ),
    }
}
fn token() -> Result<String> {
    let token = raw("GH_TOKEN", "");
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        crate::error::bail!("Explicit scoped installation/workflow credential is required");
    }
    Ok(token)
}
pub fn run(operation: &str) -> Result<u8> {
    match operation {
        "gate-level" => {
            output(
                "level",
                policy::gate_level(&raw("EVENT_NAME", ""), &raw("OPERATION", ""))?,
                None,
            )?;
            Ok(0)
        }
        "push-path-filter" => push_paths(),
        "kicker-dispatch" => {
            let route = policy::dispatch_route(
                &raw("EVENT_NAME", ""),
                &raw("SCHEDULE", ""),
                &raw("DISPATCH_OPERATION", ""),
                &raw("DISPATCH_FORCE", ""),
                &raw("PUSH_FORCE", ""),
            )?;
            for (key, value) in route.as_object().unwrap() {
                output(key, value.as_str().unwrap(), None)?;
            }
            Ok(0)
        }
        "kicker-validate-route" => {
            policy::validate_route(
                &raw("OPERATION", ""),
                &raw("TARGET_REF", ""),
                &raw("RUN_PUBLISH", ""),
                &raw("RUN_SECURITY", ""),
            )?;
            println!(
                "::notice title=Dispatch route::Known operation, exact target and semantically consistent stage flags validated."
            );
            Ok(0)
        }
        "kicker-route-verdict" => {
            let verdict = policy::route_verdict(&values(&[
                "OPERATION",
                "TARGET_REF",
                "PARSE_RESULT",
                "SYNC_DEV_RESULT",
                "SYNC_MAIN_RESULT",
                "SYNC_DEV_CHANGED",
                "SYNC_MAIN_CHANGED",
                "ACTION_TEST_RESULT",
                "METADATA_RESULT",
                "MARKETPLACE_VALIDATE_RESULT",
                "MARKETPLACE_RELEASE_RESULT",
                "RELEASE_DEV_RESULT",
                "RELEASE_MAIN_RESULT",
            ]))?;
            if verdict == "deferred" {
                println!(
                    "::notice title=Dispatch route deferred::Managed routing inputs changed; fresh commit must start a new run. This route was not completed."
                );
            } else {
                println!(
                    "::notice title=Dispatch route complete::Selected owning job acknowledged success."
                );
            }
            Ok(0)
        }
        "release-readiness-findings" => {
            output(
                "findings",
                &serde_json::to_string(&policy::release_findings(
                    &raw("VALIDATION_OUTCOME", ""),
                    &raw("CONFIG_OUTCOME", ""),
                    &raw("FINDINGS", ""),
                ))?,
                Some("__BOS_EOF__"),
            )?;
            Ok(0)
        }
        "hub-sync-propagate" => {
            policy::propagate(
                &Github::new(&token()?)?,
                &raw("REPO", ""),
                &raw("REF_NAME", ""),
            )?;
            println!(
                "Fixed same-repository fanout handoff acknowledged; no run ID or downstream completion inferred."
            );
            Ok(0)
        }
        "gatewall-smoke" => {
            policy::smoke(&Github::new(&token()?)?, &raw("CAPABILITY", ""))?;
            println!(
                "::notice title=Gatewall identity verified::Requested subset's installation-token identity read succeeded. Live write permissions were not probed."
            );
            Ok(0)
        }
        _ => crate::error::bail!("Unknown native orchestration workflow operation"),
    }
}
