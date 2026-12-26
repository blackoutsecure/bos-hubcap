use crate::{Result, value::text};
use automation_domain::PolicyError;
use regex::{Captures, Regex};
use serde_json::{Value, json};
use std::collections::HashSet;

pub fn s<'a>(input: &'a Value, key: &str, default: &'a str) -> &'a str {
    input.get(key).and_then(Value::as_str).unwrap_or(default)
}
fn deny(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn hub_ref(event: &str, base: &str, merge_base: &str, reference: &str) -> &'static str {
    let selected = match event {
        "pull_request" | "pull_request_target" => base,
        "merge_group" => merge_base.strip_prefix("refs/heads/").unwrap_or(merge_base),
        _ => reference,
    };
    if selected == "main" { "main" } else { "dev" }
}
/// A publication decision, not an authorization grant. Explicit overrides are
/// exact booleans; automatic publication needs a known exact default-branch push.
pub fn publication_gate(
    override_value: &str,
    event: &str,
    reference: &str,
    default_branch: &str,
) -> Result<bool> {
    match override_value {
        "true" => Ok(true),
        "false" => Ok(false),
        "" => Ok(!default_branch.is_empty()
            && event == "push"
            && reference == format!("refs/heads/{default_branch}")),
        _ => Err(deny(
            "publication override must be empty, 'true', or 'false'",
        )),
    }
}
pub fn context(input: &Value, now: &str) -> Result<Value> {
    let publish = publication_gate(
        s(input, "INPUT_PUBLISH", ""),
        s(input, "EVENT_NAME", ""),
        s(input, "REF", ""),
        s(input, "DEFAULT_BRANCH", ""),
    )?
    .to_string();
    let auto = s(input, "AUTO_RESOLVE", "true");
    if !["true", "false"].contains(&auto) {
        return Err(deny(
            "publish_override and auto_resolve_version must be 'true' or 'false'",
        ));
    }
    let version = if auto == "true" {
        s(input, "RESOLVED_VERSION", "")
    } else {
        let v = s(input, "INPUT_VERSION", "");
        if v.is_empty() { s(input, "SHA", "") } else { v }
    };
    let date = s(input, "INPUT_BUILD_DATE", "");
    let date = if date.is_empty() {
        if auto == "true" {
            s(input, "RESOLVED_BUILD_DATE", "")
        } else {
            now
        }
    } else {
        date
    };
    if version.is_empty() {
        return Err(deny("no version could be resolved"));
    }
    if version.contains(['\n', '\r', '\t', ' ']) {
        return Err(deny("resolved version contains whitespace"));
    }
    if date.contains(['\n', '\r', '\t']) {
        return Err(deny("build_date contains newlines/tabs"));
    }
    Ok(json!({"publish":publish,"version":version,"build_date":date}))
}
fn increment(number: &str) -> String {
    let mut digits = number.trim_start_matches('0').as_bytes().to_vec();
    if digits.is_empty() {
        return "1".into();
    }
    for d in digits.iter_mut().rev() {
        if *d < b'9' {
            *d += 1;
            return String::from_utf8(digits).unwrap();
        }
        *d = b'0';
    }
    digits.insert(0, b'1');
    String::from_utf8(digits).unwrap()
}
pub fn next_tag(explicit: &str, bump: &str, first: &str, tags: &[String]) -> Result<Value> {
    let explicit = explicit.trim();
    let bump = bump.trim().to_lowercase();
    let bump = if bump.is_empty() { "patch" } else { &bump };
    let first = first.trim();
    if !["patch", "minor", "major", "none"].contains(&bump) {
        return Err(deny("bump must be patch, minor, major, or none"));
    }
    let stable = Regex::new(r"^v(\d+)\.(\d+)\.(\d+)$").unwrap();
    if !stable.is_match(first) {
        return Err(deny("first_tag must be stable v-prefixed SemVer"));
    }
    let mut stable_tags = tags
        .iter()
        .filter(|t| stable.is_match(t))
        .collect::<Vec<_>>();
    stable_tags.sort_by(|a, b| crate::refs::compare(a, b));
    let previous = stable_tags.last().map(|t| t.as_str()).unwrap_or("");
    let (tag, effective, automatic) = if !explicit.is_empty() {
        (explicit.to_owned(), "none", false)
    } else {
        if bump == "none" {
            return Err(deny("tag_name is required when bump is none"));
        }
        let tag = if previous.is_empty() {
            first.to_owned()
        } else {
            let caps = stable.captures(previous).unwrap();
            let normalize = |s: &str| {
                let v = s.trim_start_matches('0');
                if v.is_empty() {
                    "0".into()
                } else {
                    v.to_owned()
                }
            };
            match bump {
                "patch" => format!(
                    "v{}.{}.{}",
                    normalize(&caps[1]),
                    normalize(&caps[2]),
                    increment(&caps[3])
                ),
                "minor" => format!("v{}.{}.0", normalize(&caps[1]), increment(&caps[2])),
                _ => format!("v{}.0.0", increment(&caps[1])),
            }
        };
        (tag, bump, true)
    };
    if !Regex::new(r"^v\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$")
        .unwrap()
        .is_match(&tag)
    {
        return Err(deny("tag_name must be v-prefixed SemVer"));
    }
    if tags.contains(&tag) {
        return Err(deny("tag already exists"));
    }
    Ok(
        json!({"tag_name":tag,"previous_tag":previous,"auto_resolved":automatic.to_string(),"bump":effective}),
    )
}
pub fn docker_tag(value: &str) -> bool {
    Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
        .unwrap()
        .is_match(value)
}
pub fn first_version_line(body: &str) -> String {
    body.lines()
        .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}
pub fn docker_tags(
    input: &Value,
    dockerfile: Option<&str>,
    version_file: Option<&str>,
    now: &str,
) -> Result<Value> {
    let source = s(input, "VERSION_SOURCE", "auto");
    if !["auto", "dockerfile", "file", "git_tag", "sha"].contains(&source) {
        return Err(deny(
            "version_source must be one of: auto|dockerfile|file|git_tag|sha",
        ));
    }
    let arg = s(input, "DOCKERFILE_ARG", "APP_VERSION");
    if !Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$")
        .unwrap()
        .is_match(arg)
    {
        return Err(deny("dockerfile_arg must be a valid identifier"));
    }
    let length = s(input, "SHA_LENGTH", "12")
        .parse::<usize>()
        .ok()
        .filter(|n| (4..=40).contains(n))
        .ok_or_else(|| deny("sha_length must be between 4 and 40"))?;
    let distro = s(input, "DISTRO", "");
    let override_version = s(input, "VERSION_OVERRIDE", "");
    let prefix = s(input, "SHA_TAG_PREFIX", "sha-");
    if (!distro.is_empty() && !docker_tag(distro))
        || (!override_version.is_empty() && !docker_tag(override_version))
        || (!prefix.is_empty() && !docker_tag(&format!("{prefix}deadbeef")))
    {
        return Err(deny("Invalid distro, version_override or SHA tag prefix"));
    }
    let from_docker = || {
        let re = Regex::new(&format!(r"(?m)^\s*ARG\s+{}=(.*)$", regex::escape(arg))).unwrap();
        dockerfile
            .and_then(|body| re.captures(body))
            .map(|c| {
                let v = c[1].trim_end();
                if v.len() >= 2
                    && ((v.starts_with('"') && v.ends_with('"'))
                        || (v.starts_with('\'') && v.ends_with('\'')))
                {
                    v[1..v.len() - 1].to_owned()
                } else {
                    v.to_owned()
                }
            })
            .unwrap_or_default()
    };
    let from_file = || version_file.map(first_version_line).unwrap_or_default();
    let from_tag = || {
        if s(input, "REF_TYPE", "") == "tag" {
            s(input, "REF_NAME", "").to_owned()
        } else {
            String::new()
        }
    };
    let sha = s(input, "COMMIT_SHA", "");
    let (mut version, source) = if !override_version.is_empty() {
        (override_version.to_owned(), "override")
    } else {
        match source {
            "dockerfile" => (from_docker(), "dockerfile"),
            "file" => (from_file(), "file"),
            "git_tag" => (from_tag(), "git_tag"),
            "sha" => (sha.to_owned(), "sha"),
            _ => {
                let docker = from_docker();
                let file = from_file();
                let tag = from_tag();
                if !docker.is_empty() {
                    (docker, "dockerfile")
                } else if !file.is_empty() {
                    (file, "file")
                } else if !tag.is_empty() {
                    (tag, "git_tag")
                } else {
                    (sha.into(), "sha")
                }
            }
        }
    };
    if version.is_empty() {
        return Err(deny("could not resolve version"));
    }
    if s(input, "STRIP_V_PREFIX", "true") == "true" {
        version = version.strip_prefix('v').unwrap_or(&version).to_owned();
    }
    if !docker_tag(&version) {
        return Err(deny("resolved version is not a valid Docker tag"));
    }
    let short = sha.chars().take(length).collect::<String>();
    let mut tags = vec![version.clone()];
    if !prefix.is_empty() {
        tags.push(format!("{prefix}{short}"));
    }
    if !distro.is_empty() {
        tags.extend([distro.to_owned(), format!("{version}-{distro}")]);
        if !prefix.is_empty() {
            tags.push(format!("{prefix}{short}-{distro}"));
        }
    }
    if s(input, "INCLUDE_BRANCH_TAG", "false") == "true"
        && s(input, "REF_TYPE", "") == "branch"
        && !s(input, "REF_NAME", "").is_empty()
    {
        let sanitized = s(input, "REF_NAME", "")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._-".contains(c) {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>();
        tags.push(format!("branch-{sanitized}"));
    }
    for tag in s(input, "CALLER_EXTRA_TAGS", "").lines() {
        let tag = tag.replace('\r', "").trim().to_owned();
        if !tag.is_empty() && !tag.starts_with('#') {
            tags.push(tag);
        }
    }
    let mut seen = HashSet::new();
    tags.retain(|t| seen.insert(t.clone()));
    if tags.iter().any(|t| !docker_tag(t)) {
        return Err(deny("computed tag is not a valid Docker tag"));
    }
    Ok(
        json!({"version":version,"short_sha":short,"build_date":now,"source":source,"extra_tags":tags.join("\n")}),
    )
}
pub fn upstream_inputs(input: &Value) -> Result<usize> {
    let url = s(input, "REPO_URL", "");
    let reference = s(input, "REF", "");
    let file = s(input, "VERSION_FILE", "version");
    if !url.starts_with("https://") || url.contains(['\n', '\r', '\t', ' ']) {
        return Err(deny("repo_url must be a single HTTPS URL"));
    }
    if reference.is_empty()
        || reference.starts_with('-')
        || reference.contains("..")
        || !Regex::new(r"^[A-Za-z0-9._/-]+$")
            .unwrap()
            .is_match(reference)
    {
        return Err(deny("ref must be a safe nonempty branch, tag or commit"));
    }
    if file.starts_with('/') || file.contains("..") || file.contains(['\n', '\r', '\t', ' ']) {
        return Err(deny("version_file must be a safe repository-relative path"));
    }
    for key in ["FALLBACK_DESCRIBE", "FALLBACK_SHA", "STRIP_V_PREFIX"] {
        if !["true", "false"].contains(&s(input, key, "true")) {
            return Err(deny("upstream fallback flags must be 'true' or 'false'"));
        }
    }
    s(input, "SHA_LENGTH", "12")
        .parse::<usize>()
        .ok()
        .filter(|n| (4..=40).contains(n))
        .ok_or_else(|| deny("sha_length must be between 4 and 40"))
}
pub fn template(template: &str, mut builtins: Value, extra: &str) -> Result<String> {
    let mut extras = serde_json::Map::new();
    let key_pattern = Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap();
    for (i, line) in extra.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(PolicyError(format!(
                "extra_context line {} missing '='",
                i + 1
            )));
        };
        let key = key.trim();
        if !key_pattern.is_match(key) {
            return Err(deny("extra_context key must match ^[A-Z][A-Z0-9_]*$"));
        }
        extras.insert(key.into(), json!(value));
    }
    let title = |key: &str| {
        let mut previous_alpha = false;
        key.replace('_', " ")
            .chars()
            .map(|c| {
                let output = if previous_alpha {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                };
                previous_alpha = c.is_ascii_alphabetic();
                output
            })
            .collect::<String>()
    };
    builtins["extra_section"] = json!(
        extras
            .iter()
            .map(|(k, v)| format!("- **{}:** {}", title(k), v.as_str().unwrap()))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let re = Regex::new(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}").unwrap();
    for c in re.captures_iter(template) {
        if builtins.get(&c[1]).is_none() && !extras.contains_key(&c[1].to_uppercase()) {
            return Err(PolicyError(format!(
                "template references unknown placeholder: {{{{ {} }}}}",
                &c[1]
            )));
        }
    }
    Ok(re
        .replace_all(template, |c: &Captures| {
            builtins
                .get(&c[1])
                .or_else(|| extras.get(&c[1].to_uppercase()))
                .map(|v| v.as_str().map(str::to_owned).unwrap_or_else(|| text(v)))
                .unwrap_or_default()
        })
        .into_owned())
}
pub fn commits(compare: &Value) -> Result<Vec<(String, String)>> {
    let commits = compare["commits"]
        .as_array()
        .ok_or_else(|| deny("Compare API omitted commits array"))?;
    let noisy =
        Regex::new(r"^release: v[0-9]|^Bump .+ from .+ to .+$|^chore\(deps\): bump ").unwrap();
    Ok(commits
        .iter()
        .rev()
        .take(250)
        .filter_map(|v| {
            let sha = v["sha"].as_str()?;
            let subject = v["commit"]["message"]
                .as_str()?
                .split('\n')
                .next()
                .unwrap_or("");
            if noisy.is_match(subject) {
                None
            } else {
                Some((
                    sha.chars().take(7).collect(),
                    subject
                        .replace('\\', "\\\\")
                        .replace('\t', "\\t")
                        .replace('\r', "\\r"),
                ))
            }
        })
        .collect())
}
pub fn group_commits(commits: &[(String, String)]) -> String {
    let sections = [
        ("feat", "Features"),
        ("fix", "Fixes"),
        ("security", "Security"),
        ("perf", "Performance"),
        ("refactor", "Refactoring"),
        ("docs", "Documentation"),
        ("test", "Tests"),
        ("ci", "CI / Build"),
        ("chore", "Internal"),
        ("other", "Other"),
    ];
    let re = Regex::new(r"^([a-zA-Z]+)(\([^)]*\))?!?:.*$").unwrap();
    let mut buckets = vec![String::new(); sections.len()];
    for (sha, subject) in commits {
        let prefix = re
            .captures(subject)
            .map(|c| c[1].to_lowercase())
            .unwrap_or_else(|| subject.to_lowercase());
        let prefix = match prefix.as_str() {
            "build" => "ci",
            "style" => "chore",
            _ => &prefix,
        };
        let index = sections
            .iter()
            .position(|(key, _)| *key == prefix)
            .unwrap_or(9);
        buckets[index].push_str(&format!("- {subject} (`{sha}`)\n"));
    }
    let mut output = String::new();
    for ((_, heading), body) in sections.iter().zip(buckets) {
        if !body.is_empty() {
            output.push_str(&format!("### {heading}\n\n{body}\n"));
        }
    }
    if output.is_empty() {
        "_No notable changes._\n\n".into()
    } else {
        output
    }
}
pub fn changelog(previous: &str, commits: &[(String, String)], body: &str) -> String {
    format!(
        "### Changes since `{previous}`\n\n{body}\n<details><summary>Raw commits ({})</summary>\n\n```\n{}```\n</details>\n",
        commits.len(),
        commits
            .iter()
            .map(|(sha, subject)| format!("{sha}  {subject}\n"))
            .collect::<String>()
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_context_and_publish_are_not_alias_authorization() {
        assert_eq!(hub_ref("pull_request", "dev", "", "main"), "dev");
        assert_eq!(
            hub_ref("merge_group", "", "refs/heads/main", "feature"),
            "main"
        );
        assert_eq!(context(&json!({"AUTO_RESOLVE":"false","EVENT_NAME":"push","DEFAULT_BRANCH":"main","REF":"refs/tags/main","SHA":"abc"}),"now").unwrap()["publish"],"false");
        assert!(context(&json!({"AUTO_RESOLVE":"true","RESOLVED_VERSION":""}), "now").is_err());
        assert!(context(&json!({"INPUT_PUBLISH":"yes"}), "now").is_err());
    }
    #[test]
    fn tag_bumps_numeric_and_ignores_prerelease() {
        let tags = vec!["v1.2.9".into(), "v1.2.10".into(), "v99.0.0-rc.1".into()];
        assert_eq!(
            next_tag("", "patch", "v0.0.1", &tags).unwrap()["tag_name"],
            "v1.2.11"
        );
        assert_eq!(
            next_tag("", "minor", "v0.0.1", &tags).unwrap()["tag_name"],
            "v1.3.0"
        );
        assert!(next_tag("v1.2.10", "major", "v0.0.1", &tags).is_err());
        assert!(next_tag("", "none", "v0.0.1", &[]).is_err());
        assert!(next_tag("v1.0.0", "patch", "bad", &[]).is_err());
    }
    #[test]
    fn docker_cascade_order_and_explicit_empty_prefix() {
        let input = json!({"COMMIT_SHA":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","DISTRO":"alpine","SHA_TAG_PREFIX":"","INCLUDE_BRANCH_TAG":"true","REF_TYPE":"branch","REF_NAME":"feature/x","CALLER_EXTRA_TAGS":"# skip\r\n1.2.3\n custom \n"});
        let result = docker_tags(
            &input,
            Some("ARG APP_VERSION=\"v1.2.3\"\n"),
            Some("other"),
            "now",
        )
        .unwrap();
        assert_eq!(result["source"], "dockerfile");
        assert_eq!(
            result["extra_tags"],
            "1.2.3\nalpine\n1.2.3-alpine\nbranch-feature-x\ncustom"
        );
        assert!(
            docker_tags(
                &input,
                Some("ARG APP_VERSION=bad version"),
                Some("good"),
                "now"
            )
            .is_err()
        );
    }
    #[test]
    fn one_pass_template_unknowns_and_extra_validation() {
        let builtins = json!({"version":"{{ unknown }}","tag_name":"v1"});
        assert_eq!(
            template(
                "{{ version }} {{ foo }} {{ extra_section }}",
                builtins.clone(),
                "FOO= bar"
            )
            .unwrap(),
            "{{ unknown }}  bar - **Foo:**  bar"
        );
        assert!(template("{{ missing }}", builtins.clone(), "").is_err());
        assert!(template("", builtins, "bad-key=x").is_err());
    }
    #[test]
    fn changelog_noise_order_and_collapsed_categories() {
        let list = commits(&json!({"commits":[
            {"sha":"1111111a","commit":{"message":"feat: oldest"}},
            {"sha":"2222222a","commit":{"message":"Bump thing from 1 to 2"}},
            {"sha":"3333333a","commit":{"message":"build: newest\nbody"}}
        ]}))
        .unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].0, "3333333");
        let body = group_commits(&list);
        assert!(body.contains("### CI / Build"));
        assert!(!body.contains("Bump"));
        assert!(changelog("v1", &list, &body).contains("Raw commits (2)"));
    }
}
