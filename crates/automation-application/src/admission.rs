use crate::{Result, value::text};
use automation_domain::{Counts, Finding, PolicyError, Severity};
use regex::Regex;
use serde_json::Value;

pub fn runner(value: &str, required: bool) -> std::result::Result<&'static str, &'static str> {
    if value.is_empty() {
        return if required {
            Err("Required variable is not set.")
        } else {
            Ok("empty (not required) - ok")
        };
    }
    if value.starts_with('[') {
        let valid = serde_json::from_str::<Value>(value).ok().is_some_and(|v| {
            v.as_array().is_some_and(|v| {
                !v.is_empty() && v.iter().all(|s| s.as_str().is_some_and(|s| !s.is_empty()))
            })
        });
        return if valid {
            Ok("JSON-array form - ok")
        } else {
            Err(
                "starts with '[' but is not a valid non-empty JSON array of non-empty label strings.",
            )
        };
    }
    if Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
        .unwrap()
        .is_match(value)
    {
        Ok("bare-label form - ok")
    } else {
        Err("is not a valid runner label. Use a bare label or JSON-array string of labels.")
    }
}
pub fn unpinned(
    body: &str,
    caller: &str,
    allow_tags: &[String],
    allow_latest: &[String],
) -> Vec<(usize, String, String)> {
    let uses = Regex::new(r"^\s*uses:\s*").unwrap();
    let comment = Regex::new(r"\s*#.*$").unwrap();
    body.lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let m = uses.find(line)?;
            let reference = comment
                .replace(&line[m.end()..], "")
                .trim()
                .trim_matches(['\'', '"'])
                .to_owned();
            if reference.is_empty()
                || reference.starts_with("./")
                || reference.starts_with("../")
                || reference.starts_with("docker://")
            {
                return None;
            }
            let Some((base, version)) = reference.rsplit_once('@') else {
                return Some((i + 1, reference, "missing `@<sha>` suffix".into()));
            };
            // Source ${ref#*@} selects everything after the FIRST @.
            let version_first = reference.split_once('@').unwrap().1;
            let owner_repo = base.split('/').take(2).collect::<Vec<_>>().join("/");
            if (!caller.is_empty() && owner_repo == caller)
                || allow_tags.contains(&owner_repo)
                || (version_first == "latest" && allow_latest.contains(&owner_repo))
                || crate::refs::immutable_sha(version_first)
            {
                return None;
            }
            Some((
                i + 1,
                reference.clone(),
                format!("version `{version}` is not a 40-char SHA"),
            ))
        })
        .collect()
}
pub struct ReadmeAudit {
    pub profile: String,
    pub findings: Vec<Finding>,
    pub counts: Counts,
}
pub fn readme(body: &str, profile: &str, org: &str) -> Result<ReadmeAudit> {
    if !["marketplace", "docker", "generic"].contains(&profile) {
        return Err(PolicyError(
            "Unknown profile. Expected one of: auto, marketplace, docker, generic.".into(),
        ));
    }
    let head = body.lines().take(30).collect::<Vec<_>>().join("\n");
    let org_regex = regex::escape(org);
    let mut findings = vec![];
    let mut rule =
        |id: &str, pattern: &str, control: &str, pass: &str, fail: &str, remediation: String| {
            let ok = Regex::new(&format!("(?m){pattern}"))
                .unwrap()
                .is_match(&head);
            findings.push(Finding {
                id: id.into(),
                severity: if ok { Severity::Pass } else { Severity::Fail },
                control: control.into(),
                evidence: if ok { pass } else { fail }.into(),
                remediation: if ok { "—".into() } else { remediation },
                group: if id == "RH001" {
                    "RH00"
                } else if profile == "marketplace" {
                    "RH01"
                } else if profile == "docker" {
                    "RH02"
                } else {
                    "RH03"
                }
                .into(),
            });
        };
    rule(
        "RH001",
        r"\[!\[Made by BlackoutSecure\]\(https://img\.shields\.io/badge/made%20by-BlackoutSecure-[0-9a-fA-F]{6}",
        "Made by BlackoutSecure badge",
        "badge found in the header",
        "badge not found in the first 30 lines",
        format!(
            "Add `[![Made by BlackoutSecure](https://img.shields.io/badge/made%20by-BlackoutSecure-1f1f1f)](https://github.com/{org})`"
        ),
    );
    match profile {
        "marketplace" => {
            rule("RH010",r"^# Blackout Secure ","Canonical H1 heading","first heading matches `# Blackout Secure <Name>`","first heading does not match the required pattern","Set the first heading to `# Blackout Secure <Name>` (Marketplace listing depends on the canonical org prefix)".into());
            rule(
                "RH011",
                r"^\*\*Copyright © [0-9]{4}(-[0-9]{4})? Blackout Secure \| Apache License 2\.0\*\*$",
                "Copyright line",
                "copyright line present and correctly formatted",
                "copyright line missing or malformed",
                "Add `**Copyright © <year[-year]> Blackout Secure | Apache License 2.0**`".into(),
            );
            rule("RH012",r"\[!\[Marketplace\]\(https://img\.shields\.io/badge/GitHub%20Marketplace-blue\?logo=github\)\]\(https://github\.com/marketplace/actions/","Marketplace badge","badge found","badge not found","Add `[![Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-blue?logo=github)](https://github.com/marketplace/actions/<slug>)`".into());
            rule(
                "RH013",
                &format!(
                    r"\[!\[GitHub release\]\(https://img\.shields\.io/github/v/release/{org_regex}/"
                ),
                "GitHub release badge",
                "badge found",
                "badge not found",
                format!(
                    "Add `[![GitHub release](https://img.shields.io/github/v/release/{org}/<repo>?sort=semver)](https://github.com/{org}/<repo>/releases)`"
                ),
            );
            rule("RH014",r"\[!\[License\]\(https://img\.shields\.io/badge/license-Apache%202\.0-blue\)\]\(LICENSE\)","License badge","badge found","badge not found","Add `[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)`".into());
            let positions = [
                "[![Marketplace]",
                "[![GitHub release]",
                "[![License](",
                "[![Made by BlackoutSecure]",
            ]
            .map(|prefix| body.lines().position(|l| l.starts_with(prefix)));
            let ok = positions.windows(2).all(|p| match (p[0], p[1]) {
                (Some(a), Some(b)) => a < b,
                _ => true,
            });
            findings.push(Finding{id:"RH015".into(),severity:if ok{Severity::Pass}else{Severity::Warn},control:"Badge order".into(),
                evidence:if ok{"badges appear in canonical order"}else{"badges are out of canonical order"}.into(),
                remediation:if ok{"—"}else{"Reorder badges to `Marketplace -> GitHub release -> License -> Made by BlackoutSecure`"}.into(),group:"RH01".into()});
        }
        "docker" => {
            rule("RH020",r#"^<p align="center">"#,"Centered logo block","logo block present","logo block missing",r#"Add `<p align="center"><img src=".../logo.png" alt="<name> logo" width="200"></p>`"#.into());
            rule(
                "RH021",
                &format!(r"^# {org_regex}/[a-z0-9][a-z0-9._-]*$"),
                "Canonical H1 heading",
                &format!("first heading matches `# {org}/<service>`"),
                "first heading does not match the required pattern",
                format!(
                    "Set the first heading to `# {org}/<service>` (matches the published Docker Hub image name)"
                ),
            );
            for (id, label, service, remediation) in [
                (
                    "RH022",
                    "GitHub Stars",
                    "github/stars",
                    format!(
                        "Add `[![GitHub Stars](https://img.shields.io/github/stars/{org}/<repo>?style=flat-square&color=E7931D&logo=github)](.../stargazers)`"
                    ),
                ),
                (
                    "RH023",
                    "Docker Pulls",
                    "docker/pulls",
                    format!(
                        "Add `[![Docker Pulls](https://img.shields.io/docker/pulls/{org}/<image>?style=flat-square&color=E7931D&logo=docker&logoColor=FFFFFF)](https://hub.docker.com/r/{org}/<image>)`"
                    ),
                ),
                (
                    "RH024",
                    "GitHub Release",
                    "github/release",
                    format!(
                        "Add `[![GitHub Release](https://img.shields.io/github/release/{org}/<repo>.svg?style=flat-square&color=E7931D&logo=github&logoColor=FFFFFF)](.../releases)`"
                    ),
                ),
            ] {
                rule(
                    id,
                    &format!(
                        r"\[!\[{}\]\(https://img\.shields\.io/{service}/{org_regex}/[^)]*style=flat-square[^)]*color=E7931D",
                        regex::escape(label)
                    ),
                    &format!("{label} badge"),
                    "badge found with the correct brand color",
                    "badge not found, or missing the E7931D brand color",
                    remediation,
                );
            }
            rule("RH025",r"\[!\[Blackout Secure (Gatekeeper|Launchpad)\]\([^)]*color=E7931D|\[!\[Balena Hub\]\([^)]*-E7931D","Gatekeeper-or-Balena badge","badge found with the correct brand color","badge not found, or missing the brand color",
                "Add `[![Blackout Secure Gatekeeper](.../bos-universal-gatekeeper-kicker.yml?style=flat-square&label=blackout%20secure%20gatekeeper&color=E7931D)](.../bos-universal-gatekeeper-kicker.yml)` OR `[![Balena Hub](https://img.shields.io/badge/balena%20hub-<name>-E7931D?style=flat-square&logo=balena&logoColor=FFFFFF)](https://hub.balena.io/blocks/<id>/<name>)`".into());
        }
        _ => rule(
            "RH030",
            r"^# ",
            "Level-1 heading",
            "a level-1 heading is present",
            "no level-1 heading found",
            "Add a first heading `# <Title>`".into(),
        ),
    }
    let counts = Counts::from_findings(&findings);
    Ok(ReadmeAudit {
        profile: profile.into(),
        findings,
        counts,
    })
}
pub fn inspect(request: &Value) -> Result<Value> {
    if request["operation"] == "runner" {
        return Ok(
            match runner(
                request["value"].as_str().unwrap_or(""),
                request["required"] == true,
            ) {
                Ok(detail) => serde_json::json!({"valid":true,"detail":detail}),
                Err(detail) => serde_json::json!({"valid":false,"detail":detail}),
            },
        );
    }
    Err(PolicyError(format!(
        "Unknown admission operation {}",
        text(&request["operation"])
    )))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runner_has_distinct_source_coercions() {
        for value in ["", "[]", "[1]", r#"[""]"#, " ubuntu-latest", "bad runner"] {
            assert!(runner(value, true).is_err());
        }
        assert!(runner("", false).is_ok());
        assert!(runner(r#"[" "]"#, true).is_ok());
        assert!(runner("ubuntu-latest", true).is_ok());
    }
    #[test]
    fn pin_allowlist_is_exact_and_all_offenders_are_reported() {
        let body = "uses: x/y@main\nuses: x/y/sub@latest\nuses: ./local\nuses: docker://thing\nuses: other/repo@bad\nuses: missing\n";
        assert_eq!(unpinned(body, "", &[], &["x/y".into()]).len(), 3);
        assert_eq!(unpinned(body, "x/y", &[], &[]).len(), 2);
    }
    #[test]
    fn header_scope_is_thirty_physical_lines() {
        let body = format!(
            "{}\n# Title\n[![Made by BlackoutSecure](https://img.shields.io/badge/made%20by-BlackoutSecure-abcdef)](url)",
            "\n".repeat(30)
        );
        let result = readme(&body, "generic", "blackoutsecure").unwrap();
        assert_eq!(result.counts.fail, 2);
    }
}
