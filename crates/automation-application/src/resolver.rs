use crate::{JsonHttp, Result, refs};
use automation_domain::PolicyError;
use serde_json::{Value, json};

fn get(http: &impl JsonHttp, path: &str) -> Result<Value> {
    let response = http.request("GET", path, None)?;
    if response.status != 200 {
        return Err(PolicyError(format!(
            "Ref lookup failed (HTTP {})",
            response.status
        )));
    }
    Ok(response.body)
}
fn page(http: &impl JsonHttp, path: &str) -> Result<Vec<Value>> {
    let mut all = vec![];
    for page in 1..=5 {
        let batch = get(http, &format!("{path}?per_page=100&page={page}"))?;
        let Some(batch) = batch.as_array() else {
            break;
        };
        all.extend(batch.clone());
        if batch.len() < 100 {
            break;
        }
    }
    Ok(all)
}
fn segment(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
pub fn resolve(
    http: &impl JsonHttp,
    repo: &str,
    channel: &str,
    source: &str,
    pattern: &str,
) -> Result<Value> {
    if !refs::repository(repo) {
        return Err(PolicyError(
            "input 'repository' must be 'owner/name'".into(),
        ));
    }
    if !refs::CHANNELS.contains(&channel) {
        return Err(PolicyError("Invalid ref channel".into()));
    }
    if !["auto", "releases", "tags"].contains(&source) {
        return Err(PolicyError(
            "input 'source' must be auto, releases, or tags".into(),
        ));
    }
    // Validate regex before doing even a read.
    refs::select(&[], pattern, channel, true)?;
    let winner = if source != "tags" {
        refs::select(
            &page(http, &format!("/repos/{repo}/releases"))?,
            pattern,
            channel,
            true,
        )?
        .map(|v| (v, true))
    } else {
        None
    };
    let (winner, releases) = if let Some(w) = winner {
        w
    } else {
        if source == "releases" {
            return Err(PolicyError("No matching non-draft release".into()));
        }
        (
            refs::select(
                &page(http, &format!("/repos/{repo}/tags"))?,
                pattern,
                channel,
                false,
            )?
            .ok_or_else(|| PolicyError("No matching tag".into()))?,
            false,
        )
    };
    let tag = winner[if releases { "tag_name" } else { "name" }]
        .as_str()
        .ok_or_else(|| PolicyError("Invalid tag response".into()))?;
    let reference = get(
        http,
        &format!("/repos/{repo}/git/ref/tags/{}", segment(tag)),
    )?;
    let mut object = reference["object"].clone();
    // Source peeled one level; bounded recursive peeling also rejects tag cycles
    // instead of misrepresenting an annotated-tag object SHA as a commit SHA.
    for _ in 0..8 {
        if object["type"] != "tag" {
            break;
        }
        let sha = object["sha"]
            .as_str()
            .filter(|s| refs::immutable_sha(s))
            .ok_or_else(|| PolicyError("Invalid annotated tag SHA".into()))?;
        object = get(http, &format!("/repos/{repo}/git/tags/{sha}"))?["object"].clone();
    }
    let sha = object["sha"]
        .as_str()
        .filter(|s| refs::immutable_sha(s))
        .ok_or_else(|| PolicyError("Could not peel tag to a commit SHA".into()))?;
    if object["type"] != "commit" {
        return Err(PolicyError("Tag did not resolve to a commit".into()));
    }
    Ok(
        json!({"tag":tag,"sha":sha,"is_prerelease":if refs::prerelease(tag)||(releases&&winner["prerelease"]==true){"true"}else{"false"},
        "published_at":if releases{winner["published_at"].as_str().unwrap_or("")}else{""},
        "html_url":if releases{winner["html_url"].as_str().unwrap_or("")}else{""},"source":if releases{"releases"}else{"tags"}}),
    )
}
