use crate::{JsonHttp, Result, workflow_runtime::value};
use automation_domain::PolicyError;
use serde_json::{Value, json};
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub const OPERATIONS: &[&str] = &[
    "full",
    "release_only",
    "security_only",
    "sync_only",
    "action_test",
    "metadata",
    "marketplace_validate",
    "marketplace_release",
];
pub fn gate_level(event: &str, operation: &str) -> Result<&'static str> {
    if !["push", "schedule", "workflow_dispatch"].contains(&event) {
        return Err(error(
            "Unknown managed trigger; no authorization classification",
        ));
    }
    if event != "workflow_dispatch" {
        return Ok("automatic");
    }
    let operation = if operation.is_empty() {
        "full"
    } else {
        operation
    };
    match operation {
        "full" | "release_only" | "marketplace_release" => Ok("high"),
        "sync_only" | "metadata" => Ok("standard"),
        "security_only" | "marketplace_validate" | "action_test" => Ok("low"),
        _ => Err(error(
            "Unknown operation; refusing to reach write-capable sync",
        )),
    }
}
fn flags(operation: &str) -> Result<(bool, bool)> {
    if !OPERATIONS.contains(&operation) {
        return Err(error("Unknown managed dispatch operation"));
    }
    Ok((
        ["full", "release_only"].contains(&operation),
        ["full", "security_only"].contains(&operation),
    ))
}
pub fn dispatch_route(
    event: &str,
    schedule: &str,
    operation: &str,
    force: &str,
    push_force: &str,
) -> Result<Value> {
    gate_level(event, operation)?;
    let operation = if event == "workflow_dispatch" && !operation.is_empty() {
        operation
    } else {
        "full"
    };
    let force = match event {
        "workflow_dispatch" => {
            crate::delivery_files::boolean(if force.is_empty() { "false" } else { force })?
        }
        "push" => crate::delivery_files::boolean(if push_force.is_empty() {
            "false"
        } else {
            push_force
        })?,
        "schedule" => schedule == "41 3 * * 0",
        _ => return Err(error("Unknown managed trigger")),
    };
    let (publish, security) = flags(operation)?;
    Ok(
        json!({"operation":operation,"force":force.to_string(),"run_publish":publish.to_string(),"run_security":security.to_string()}),
    )
}
pub fn validate_route(operation: &str, target: &str, publish: &str, security: &str) -> Result<()> {
    if !["dev", "main"].contains(&target) {
        return Err(error("Invalid target_ref; aliases are not a route verdict"));
    }
    let expected = flags(operation)?;
    if (
        crate::delivery_files::boolean(publish)?,
        crate::delivery_files::boolean(security)?,
    ) != expected
    {
        return Err(error(
            "Stage routing flags do not match the selected operation",
        ));
    }
    Ok(())
}
pub fn configured_patterns(config: &Value) -> Result<Option<Vec<String>>> {
    let nested = &config["launchpad"]["triggers"]["push_paths"];
    let patterns = if nested.is_null() || nested == false {
        &config["triggers"]["push_paths"]
    } else {
        nested
    };
    if patterns.is_null() || patterns == false {
        return Ok(None);
    }
    let values = patterns
        .as_array()
        .ok_or_else(|| error("Push path relevance configuration is Not Assessed"))?;
    let mut result = Vec::new();
    for value in values {
        if value.is_null() || value == false {
            continue;
        }
        let value = value
            .as_str()
            .ok_or_else(|| error("Push path patterns must be strings"))?;
        result.extend(
            value
                .split('\n')
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        );
    }
    if result.len() > 1024 {
        return Err(error("Push relevance exceeds pattern budget"));
    }
    if result.is_empty() {
        Ok(None)
    } else {
        Ok(Some(result))
    }
}
/// Bash case glob, not gitignore/minimatch: `*` crosses '/', braces are literal.
pub fn glob_match(pattern: &str, path: &str) -> Result<bool> {
    if pattern.len() > 4096 {
        return Err(error("Push path pattern exceeds its byte budget"));
    }
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut i = 0;
    let mut regex = String::from("(?s)^");
    while i < chars.len() {
        match chars[i] {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            '\\' => {
                i += 1;
                if let Some(c) = chars.get(i) {
                    regex.push_str(&regex::escape(&c.to_string()));
                } else {
                    return Err(error("Unterminated push path escape"));
                }
            }
            '[' => {
                let mut end = i + 1;
                if chars.get(end) == Some(&'!') || chars.get(end) == Some(&'^') {
                    end += 1;
                }
                if chars.get(end) == Some(&']') {
                    end += 1;
                }
                while end < chars.len() {
                    if chars[end] == '[' && chars.get(end + 1) == Some(&':') {
                        end += 2;
                        while end + 1 < chars.len() && !(chars[end] == ':' && chars[end + 1] == ']')
                        {
                            end += 1;
                        }
                        end += 2;
                        continue;
                    }
                    if chars[end] == ']' {
                        break;
                    }
                    end += 1;
                }
                if end >= chars.len() {
                    return Err(error("Unterminated push path character class"));
                }
                let mut class = chars[i..=end].iter().collect::<String>();
                if class.starts_with("[!") {
                    class.replace_range(1..2, "^");
                }
                regex.push_str(&class);
                i = end;
            }
            c => regex.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    regex.push('$');
    let matcher =
        regex::Regex::new(&regex).map_err(|_| error("Push glob syntax is Not Assessed"))?;
    Ok(matcher.is_match(path))
}
pub fn path_matches(patterns: &[String], config_path: &str, changed: &[String]) -> Result<bool> {
    let mut patterns = patterns.to_vec();
    patterns.extend([
        ".github/workflows/bos-universal-gatekeeper-kicker.yml".into(),
        config_path.into(),
    ]);
    for file in changed {
        if file.is_empty() {
            continue;
        }
        for pattern in &patterns {
            if glob_match(pattern, file)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub fn route_verdict(input: &Value) -> Result<&'static str> {
    let operation = value(input, "OPERATION", "");
    flags(&operation)?;
    if operation == "sync_only" {
        if value(input, "SYNC_DEV_RESULT", "") == "success"
            || value(input, "SYNC_MAIN_RESULT", "") == "success"
        {
            return Ok("sync-complete");
        }
        return Err(error("Managed sync did not execute successfully"));
    }
    let parse = value(input, "PARSE_RESULT", "");
    if parse != "success" {
        let changed = format!(
            "{}\n{}",
            value(input, "SYNC_DEV_CHANGED", ""),
            value(input, "SYNC_MAIN_CHANGED", "")
        );
        if parse == "skipped"
            && [
                ".github/workflows/bos-universal-gatekeeper-kicker.yml",
                ".github/bos-universal-config.json",
            ]
            .iter()
            .any(|p| changed.contains(p))
        {
            return Ok("deferred");
        }
        return Err(error(
            "Config parsing did not succeed and no controlling managed-file change explains the skip",
        ));
    }
    let target = value(input, "TARGET_REF", "");
    if !["dev", "main"].contains(&target.as_str()) {
        return Err(error("Selected target route is Not Assessed"));
    }
    let key = match operation.as_str() {
        "full" | "release_only" | "security_only" => {
            if target == "dev" {
                "RELEASE_DEV_RESULT"
            } else {
                "RELEASE_MAIN_RESULT"
            }
        }
        "action_test" => "ACTION_TEST_RESULT",
        "metadata" => "METADATA_RESULT",
        "marketplace_validate" => "MARKETPLACE_VALIDATE_RESULT",
        "marketplace_release" => "MARKETPLACE_RELEASE_RESULT",
        _ => return Err(error("Unknown route operation")),
    };
    if value(input, key, "") != "success" {
        return Err(error(
            "Selected route failed, was skipped/cancelled or is Not Assessed; no completion claim",
        ));
    }
    Ok("complete")
}
pub fn release_findings(producer: &str, config: &str, raw: &str) -> Value {
    if producer == "success"
        && config == "success"
        && let Ok(value) = serde_json::from_str::<Value>(raw)
        && value.as_array().is_some_and(|a| {
            !a.is_empty()
                && a.iter().all(|f| {
                    f.is_object()
                        && f["id"].as_str().is_some_and(|id| !id.is_empty())
                        && f["severity"].as_str().is_some_and(|s| {
                            ["pass", "warn", "fail", "skip", "disabled", "not_applicable"]
                                .contains(&s)
                        })
                })
        })
    {
        return value;
    }
    json!([{"id":"RV000","severity":"fail","control":"Release validation runtime assessment","group":"policy","evidence":"Config or validation runtime did not produce an acknowledged nonempty findings array; Not Assessed.","remediation":"Fix the missing/failed/skipped validation runtime before publishing. No empty success report is substituted."}])
}
pub fn propagate(http: &impl JsonHttp, repo: &str, reference: &str) -> Result<()> {
    if reference != "main"
        || !regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
            .unwrap()
            .is_match(repo)
    {
        return Err(error(
            "Hub propagation requires the exact known main repository context",
        ));
    }
    let response = http.request(
        "POST",
        &format!("/repos/{repo}/actions/workflows/bos-org-kicker-fanout.yml/dispatches"),
        Some(&json!({"ref":reference,"inputs":{"kicker":"gatekeeper","dry_run":"false"}})),
    )?;
    if response.status != 204 {
        return Err(error(
            "Hub fanout handoff was denied or outcome is unknown; inspect before rerun; no automatic retry",
        ));
    }
    Ok(())
}
pub fn smoke(http: &impl JsonHttp, capability: &str) -> Result<()> {
    if ![
        "administration",
        "workflow-sync",
        "release",
        "security",
        "dispatch",
        "upstream-read",
    ]
    .contains(&capability)
    {
        return Err(error("Unknown Gatewall capability subset"));
    }
    let response = http.request("GET", "/installation/repositories", None)?;
    if response.status != 200 {
        return Err(error("Installation-token identity is Not Assessed"));
    }
    let count = response.body["total_count"]
        .as_u64()
        .ok_or_else(|| error("Installation repository count is Not Assessed"))?;
    let repositories = response.body["repositories"]
        .as_array()
        .ok_or_else(|| error("Installation repository inventory is Not Assessed"))?;
    if repositories.len() as u64 > count {
        return Err(error("Installation repository inventory is inconsistent"));
    }
    Ok(())
}
