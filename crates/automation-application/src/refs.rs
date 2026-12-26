use crate::{
    Result,
    value::{fallback, truth},
};
use automation_domain::PolicyError;
use regex::{Captures, Regex};
use serde_json::{Value, json};
use std::cmp::Ordering;

pub const DEFAULT_TAG_PATTERN: &str = r"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$";
pub const CHANNELS: [&str; 5] = [
    "auto",
    "stable",
    "prerelease",
    "prerelease-preferred",
    "pre-latest",
];
pub fn repository(repo: &str) -> bool {
    Regex::new(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
        .unwrap()
        .is_match(repo)
}
pub fn immutable_sha(sha: &str) -> bool {
    Regex::new(r"^[0-9a-f]{40}$").unwrap().is_match(sha)
}
fn parse(tag: &str) -> Option<(Vec<String>, Option<Vec<String>>)> {
    let re = Regex::new(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")
        .unwrap();
    re.captures(tag.trim()).map(|c| {
        (
            (1..4).map(|i| c[i].to_owned()).collect(),
            c.get(4)
                .map(|v| v.as_str().split('.').map(str::to_owned).collect()),
        )
    })
}
fn number_cmp(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
pub fn compare(a: &str, b: &str) -> Ordering {
    match (parse(a), parse(b)) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (Some((a, ap)), Some((b, bp))) => {
            for (a, b) in a.iter().zip(&b) {
                let o = number_cmp(a, b);
                if o != Ordering::Equal {
                    return o;
                }
            }
            match (ap, bp) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => {
                    for (a, b) in a.iter().zip(&b) {
                        let an = a.chars().all(|c| c.is_ascii_digit()) && !a.is_empty();
                        let bn = b.chars().all(|c| c.is_ascii_digit()) && !b.is_empty();
                        let order = match (an, bn) {
                            (true, true) => number_cmp(a, b),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            _ => a.cmp(b),
                        };
                        if order != Ordering::Equal {
                            return order;
                        }
                    }
                    a.len().cmp(&b.len())
                }
            }
        }
    }
}
pub fn prerelease(tag: &str) -> bool {
    parse(tag).is_some_and(|(_, pre)| pre.is_some())
}
pub fn select(
    items: &[Value],
    pattern: &str,
    channel: &str,
    releases: bool,
) -> Result<Option<Value>> {
    if !CHANNELS.contains(&channel) {
        return Err(PolicyError(
            "input 'channel' must be auto, stable, prerelease, prerelease-preferred, or pre-latest"
                .into(),
        ));
    }
    let re = fancy_regex::RegexBuilder::new(if pattern.is_empty() {
        DEFAULT_TAG_PATTERN
    } else {
        pattern
    })
    .backtrack_limit(1_000_000)
    .build()
    .map_err(|_| PolicyError("input 'tag_pattern' is not a valid or supported regex".into()))?;
    let key = if releases { "tag_name" } else { "name" };
    let mut candidates = vec![];
    for v in items {
        if !v.is_object() {
            return Err(PolicyError("Ref inventory entries must be objects".into()));
        }
        if releases && truth(&v["draft"]) {
            continue;
        }
        if truth(&v[key]) && !v[key].is_string() {
            return Err(PolicyError(
                "Ref inventory tag names must be strings".into(),
            ));
        }
        let tag = v[key].as_str().unwrap_or("");
        let matched = re
            .find(tag)
            .map_err(|_| PolicyError("Tag pattern exceeded its bounded matching budget".into()))?;
        // Python re.match starts at zero even for an unanchored pattern.
        if !matched.is_some_and(|m| m.start() == 0) {
            continue;
        }
        let pre = prerelease(tag) || (releases && truth(&v["prerelease"]));
        if (channel == "stable" && pre) || (channel == "prerelease" && !pre) {
            continue;
        }
        candidates.push((v, pre));
    }
    if ["prerelease-preferred", "pre-latest"].contains(&channel)
        && candidates.iter().any(|(_, p)| *p)
    {
        candidates.retain(|(_, p)| *p);
    }
    // Stable sort and last wins preserves equal-core/build-metadata ties.
    candidates.sort_by(|(a, _), (b, _)| {
        compare(a[key].as_str().unwrap_or(""), b[key].as_str().unwrap_or(""))
    });
    Ok(candidates.last().map(|(v, _)| (*v).clone()))
}
pub fn rewrite(body: &str, repo: &str, sha: &str, tag: &str) -> Result<(String, Vec<String>)> {
    if !repository(repo) || !immutable_sha(sha) || tag.contains(['\n', '\r']) {
        return Err(PolicyError("Invalid immutable pin replacement".into()));
    }
    let pattern=Regex::new(&format!(r"(?P<head>uses:[ \t]+{}(?P<path>(?:/[^@\s]+)?)@)(?P<ref>[^\s#]+)(?P<trailer>[ \t]*(?:#[^\n]*)?)",regex::escape(repo))).unwrap();
    let mut old = vec![];
    let updated = pattern
        .replace_all(body, |c: &Captures| {
            old.push(c["ref"].to_owned());
            format!("{}{sha} # {tag}", &c["head"])
        })
        .into_owned();
    Ok((updated, old))
}
pub fn manifest(config: &Value) -> Result<Value> {
    let manifest = config
        .get("action_pins")
        .filter(|v| v.is_object())
        .ok_or_else(|| PolicyError("Missing action_pins object".into()))?;
    let entries = manifest["repositories"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| PolicyError("action_pins.repositories is empty".into()))?;
    for entry in entries {
        entry["repository"]
            .as_str()
            .filter(|v| repository(v))
            .ok_or_else(|| PolicyError("Invalid pin repository".into()))?;
        let mode = match entry.get("ref_mode") {
            None => "sha",
            Some(v) => v
                .as_str()
                .ok_or_else(|| PolicyError("Invalid pin ref_mode".into()))?,
        };
        if !["sha", "latest"].contains(&mode) {
            return Err(PolicyError("Invalid pin ref_mode".into()));
        }
        if mode == "latest" {
            continue;
        }
        let channel = entry.get("channel").or_else(|| manifest.get("channel"));
        let channel = match channel {
            None => "auto",
            Some(v) => v
                .as_str()
                .ok_or_else(|| PolicyError("Invalid pin channel type".into()))?,
        };
        if !CHANNELS.contains(&channel) {
            return Err(PolicyError("Invalid pin channel".into()));
        }
        let source = match entry.get("source") {
            None => "auto",
            Some(v) => v
                .as_str()
                .ok_or_else(|| PolicyError("Invalid pin source type".into()))?,
        };
        if !["auto", "releases", "tags"].contains(&source) {
            return Err(PolicyError("Invalid pin source".into()));
        }
        let pattern = &entry["tag_pattern"];
        if truth(pattern) && !pattern.is_string() {
            return Err(PolicyError("Invalid pin tag_pattern type".into()));
        }
        select(&[], pattern.as_str().unwrap_or(""), channel, true)?;
    }
    Ok(manifest.clone())
}
pub fn inspect(request: &Value) -> Result<Value> {
    match request["operation"].as_str().unwrap_or("") {
        "manifest" => manifest(&request["config"]),
        "compare" => Ok(json!(match compare(
            request["a"].as_str().unwrap_or(""),
            request["b"].as_str().unwrap_or("")
        ) {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        })),
        "prerelease" => Ok(json!(prerelease(request["tag"].as_str().unwrap_or("")))),
        "select" => Ok(select(
            request["items"]
                .as_array()
                .ok_or_else(|| PolicyError("items must be an array".into()))?,
            request["pattern"].as_str().unwrap_or(DEFAULT_TAG_PATTERN),
            request["channel"].as_str().unwrap_or("auto"),
            request["releases"] == true,
        )?
        .unwrap_or(Value::Null)),
        "rewrite" => {
            let (updated, old) = rewrite(
                request["text"].as_str().unwrap_or(""),
                request["repository"].as_str().unwrap_or(""),
                request["sha"].as_str().unwrap_or(""),
                request["tag"].as_str().unwrap_or(""),
            )?;
            Ok(json!({"text":updated,"old_refs":old}))
        }
        _ => Err(PolicyError(format!(
            "Unknown offline ref operation: {}",
            fallback(&request["operation"], "")
        ))),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_leading_zero_and_huge_numeric_semver() {
        assert_eq!(compare("v01.0.0-01", "1.0.0-1"), Ordering::Equal);
        assert_eq!(
            compare("999999999999999999999999999.0.0", "9.0.0"),
            Ordering::Greater
        );
        assert_eq!(compare("1.0.0+build.2", "v1.0.0+build.1"), Ordering::Equal);
        assert_eq!(compare("1.0.0-1", "1.0.0-alpha"), Ordering::Less);
    }
    #[test]
    fn preferred_alias_and_release_flag() {
        let list = vec![
            json!({"tag_name":"v9.0.0"}),
            json!({"tag_name":"v1.0.0","prerelease":true}),
        ];
        assert_eq!(
            select(&list, "", "pre-latest", true).unwrap().unwrap()["tag_name"],
            "v1.0.0"
        );
        assert_eq!(
            select(&list, "", "stable", true).unwrap().unwrap()["tag_name"],
            "v9.0.0"
        );
    }
    #[test]
    fn python_style_lookahead_and_backreference_patterns_remain_supported() {
        let tags = vec![
            json!({"name":"v0.0.0"}),
            json!({"name":"v1.1.0"}),
            json!({"name":"v2.3.0"}),
        ];
        assert_eq!(
            select(&tags, r"^v(?!0\.)\d+\.\d+\.\d+$", "auto", false)
                .unwrap()
                .unwrap()["name"],
            "v2.3.0"
        );
        assert_eq!(
            select(&tags, r"^v(\d+)\.\1\.0$", "auto", false)
                .unwrap()
                .unwrap()["name"],
            "v1.1.0"
        );
        assert!(select(&[Value::Null], "", "auto", false).is_err());
    }
}
