use crate::{
    JsonHttp, Result,
    value::{fallback, text, truth},
};
use automation_domain::PolicyError;
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub trait PatchPublisher {
    /// Validated-patch-only git boundary. Implementations must restore the base
    /// and remove temporary patch bytes on both success and failure.
    fn publish_patch(&self, base: &str, branch: &str, title: &str, patch: &str) -> Result<()>;
}
pub fn hash(item: &Value) -> String {
    let raw = ["recommendation_hash", "patch", "recommendation"]
        .iter()
        .find_map(|k| truth(&item[*k]).then(|| text(&item[*k])))
        .unwrap_or_default();
    Sha256::digest(raw.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub fn slug(value: &str) -> String {
    let result = Regex::new("[^a-z0-9]+")
        .unwrap()
        .replace_all(&value.to_lowercase(), "-")
        .trim_matches('-')
        .chars()
        .take(40)
        .collect::<String>();
    if result.is_empty() {
        "recommendation".into()
    } else {
        result
    }
}
fn quote(value: &str) -> String {
    let mut result = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.:~".contains(&b) {
            result.push(b as char);
        } else {
            result.push_str(&format!("%{b:02X}"));
        }
    }
    result
}
fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut result = vec![];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            result.push(v);
            i += 3;
            continue;
        }
        result.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&result).into_owned()
}
pub fn marker(key: &str) -> String {
    format!(
        "<!-- blackout-secure-remediation:finding_key={} -->",
        quote(key)
    )
}
pub fn has_validated_patch(item: &Value) -> bool {
    item["patch_status"] == "validated"
        && item["patch"].as_str().is_some_and(|p| !p.trim().is_empty())
}
pub fn inspect(request: &Value) -> Result<Value> {
    match request["operation"].as_str().unwrap_or("") {
        "marker" => Ok(json!(marker(request["key"].as_str().unwrap_or("")))),
        "index" => Ok(serde_json::to_value(index(
            request["prs"]
                .as_array()
                .ok_or_else(|| PolicyError("prs must be an array".into()))?,
        ))
        .map_err(|_| PolicyError("Cannot encode PR index".into()))?),
        "normalize" => Ok(json!(normalize(request["payload"].clone())?)),
        "validated_patch" => Ok(json!(has_validated_patch(&request["item"]))),
        "hash" => Ok(json!(hash(&request["item"]))),
        _ => Err(PolicyError("Unknown offline remediation operation".into())),
    }
}
pub fn normalize(mut payload: Value) -> Result<Vec<Value>> {
    if payload.is_object() {
        payload = payload["recommendations"].clone();
    }
    let items = payload.as_array().ok_or_else(|| {
        PolicyError(
            "recommendations must be a JSON array or an object with a recommendations array".into(),
        )
    })?;
    let mut normalized = vec![];
    for (i, item) in items.iter().enumerate() {
        if !item.is_object() {
            return Err(PolicyError(format!(
                "recommendations[{i}] must be an object"
            )));
        }
        let mut item = item.clone();
        for key in ["finding_key", "recommendation"] {
            let value = fallback(&item[key], "").trim().to_owned();
            if value.is_empty() {
                return Err(PolicyError(format!(
                    "recommendations[{i}] is missing {key}"
                )));
            }
            item[key] = json!(value);
        }
        item["patch_status"] = json!(
            fallback(&item["patch_status"], "unavailable")
                .trim()
                .to_lowercase()
        );
        normalized.push(item);
    }
    Ok(normalized)
}
pub fn index(prs: &[Value]) -> HashMap<String, Value> {
    let structured = Regex::new(r"blackout-secure-remediation:finding_key=([^ ]+) -->").unwrap();
    let legacy = Regex::new(r"blackout-secure-remediation:([^ ]+) -->").unwrap();
    let mut by_key = HashMap::new();
    for pr in prs {
        let body = pr["body"].as_str().unwrap_or("");
        if let Some(c) = structured.captures(body) {
            by_key.insert(unquote(&c[1]), pr.clone());
        } else if let Some(c) = legacy.captures(body) {
            by_key.insert(c[1].into(), pr.clone());
        }
    }
    by_key
}
fn api(http: &impl JsonHttp, method: &str, path: &str, payload: Option<&Value>) -> Result<Value> {
    let response = http.request(method, path, payload)?;
    if !(200..300).contains(&response.status) {
        return Err(PolicyError(format!(
            "Remediation GitHub operation rejected (HTTP {}); inspect partial effects",
            response.status
        )));
    }
    Ok(response.body)
}
pub fn reconcile(
    http: &impl JsonHttp,
    git: &impl PatchPublisher,
    recommendations: Vec<Value>,
    repo: &str,
    mode: &str,
    base: &str,
    labels: &[String],
) -> Result<Vec<Value>> {
    if !["notify", "draft_pr", "pr"].contains(&mode) {
        return Err(PolicyError(
            "mode must be one of ['draft_pr', 'notify', 'pr']".into(),
        ));
    }
    if !crate::refs::repository(repo) {
        return Err(PolicyError("Invalid remediation repository".into()));
    }
    if recommendations.is_empty() {
        return Ok(vec![]);
    }
    let open = api(
        http,
        "GET",
        &format!("/repos/{repo}/pulls?state=open&per_page=100"),
        None,
    )?;
    let mut by_key = index(
        open.as_array()
            .ok_or_else(|| PolicyError("Invalid PR discovery response".into()))?,
    );
    let mut results = vec![];
    let old_hash = Regex::new(r"recommendation_hash: ([0-9a-f]+)").unwrap();
    for item in recommendations {
        let key = item["finding_key"].as_str().unwrap();
        let recommendation = item["recommendation"].as_str().unwrap();
        let title = fallback(&item["title"], recommendation).trim().to_owned();
        let current_hash = hash(&item);
        if let Some(existing) = by_key.get(key) {
            let body = existing["body"].as_str().unwrap_or("");
            let changed = old_hash.captures(body).is_none_or(|c| c[1] != current_hash);
            let status = if changed && mode != "notify" {
                api(
                    http,
                    "POST",
                    &format!("/repos/{repo}/issues/{}/comments", existing["number"]),
                    Some(
                        &json!({"body":format!("Updated recommendation ({current_hash}):\n\n{recommendation}")}),
                    ),
                )?;
                "existing_pr_updated"
            } else if !changed {
                "existing_pr_linked"
            } else {
                "no_update_needed"
            };
            results.push(json!({"finding_key":key,"status":status,"open_pr":existing["html_url"]}));
            continue;
        }
        let patch = item["patch"].as_str().unwrap_or("");
        if mode == "notify" || !has_validated_patch(&item) {
            results.push(json!({"finding_key":key,"status":"no_pr","open_pr":null,"reason":"notify mode or no validated machine-applicable patch"}));
            continue;
        }
        if base.is_empty() || base.starts_with('-') || base.contains(['\n', '\r']) {
            return Err(PolicyError("Invalid remediation base".into()));
        }
        let branch = format!("blackout-secure/remediation/{}", slug(key));
        if git.publish_patch(base, &branch, &title, patch).is_err() {
            results.push(json!({"finding_key":key,"status":"blocked","reason":"patch validation or guarded publication failed; inspect before retry"}));
            continue;
        }
        let body = format!(
            "{}\n## AI remediation\n\n{recommendation}\n\n- Confidence: `{}`\n- Rule: `{}`\n- Recommendation hash: `{current_hash}`\n\nGenerated as a draft for human review.",
            marker(key),
            item.get("confidence").map(text).unwrap_or("unknown".into()),
            item.get("rule_id")
                .map(text)
                .unwrap_or("unspecified".into())
        );
        let pr = api(
            http,
            "POST",
            &format!("/repos/{repo}/pulls"),
            Some(
                &json!({"title":title,"head":branch,"base":base,"body":body,"draft":mode=="draft_pr"}),
            ),
        )?;
        if !pr["number"].is_number() || !pr["html_url"].is_string() {
            return Err(PolicyError(
                "PR creation response is uncertain; do not retry automatically".into(),
            ));
        }
        for label in labels {
            api(
                http,
                "POST",
                &format!("/repos/{repo}/issues/{}/labels", pr["number"]),
                Some(&json!({"labels":[label]})),
            )?;
        }
        // Also prevent a duplicate key within one payload from opening another PR.
        by_key.insert(key.into(), pr.clone());
        results.push(json!({"finding_key":key,"status":"pr_created","open_pr":pr["html_url"]}));
    }
    Ok(results)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn markers_and_hashes_match_legacy_bytes() {
        let key = "rule 1/path:Ω";
        assert_eq!(
            marker(key),
            "<!-- blackout-secure-remediation:finding_key=rule%201%2Fpath:%CE%A9 -->"
        );
        let by_key = index(&[
            json!({"number":1,"body":marker(key)}),
            json!({"number":2,"body":"<!-- blackout-secure-remediation:legacy -->"}),
        ]);
        assert_eq!(by_key[key]["number"], 1);
        assert_eq!(by_key["legacy"]["number"], 2);
        assert_eq!(hash(&json!({"recommendation":"abc"})), "ba7816bf8f01cfea");
        assert_eq!(slug("!!X Y?"), "x-y");
        assert!(normalize(json!([{"finding_key":"x"}])).is_err());
    }
}
