use crate::{JsonHttp, Result, refs};
use automation_domain::PolicyError;
use base64::Engine;
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};

pub struct Options {
    pub organization: String,
    pub kicker: String,
    pub filter: String,
    pub inputs: Value,
    pub include_forks: bool,
    pub include_archived: bool,
    pub dry_run: bool,
    pub audit: String,
    pub seed_source: Option<String>,
}
#[derive(Serialize)]
pub struct FanoutReport {
    pub targets: Vec<Target>,
    pub dispatched: usize,
    pub seeded: usize,
    pub skipped: usize,
    pub failed: usize,
}
#[derive(Serialize)]
pub struct Target {
    pub repository: String,
    pub result: String,
    pub audit: String,
}
fn segment(v: &str) -> String {
    v.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
pub fn allowed(config: &Value, kicker: &str) -> Result<()> {
    if kicker != "gatekeeper" {
        return Err(PolicyError(
            "Only the declared gatekeeper kicker is allowed".into(),
        ));
    }
    let list = &config["organization"]["kicker_fanout"]["enabled_kickers"];
    if let Some(list) = list.as_array() {
        if !list.is_empty() && !list.iter().any(|v| v == kicker) {
            return Err(PolicyError(
                "kicker is not in organization.kicker_fanout.enabled_kickers".into(),
            ));
        }
    } else if !list.is_null() {
        return Err(PolicyError("enabled_kickers must be an array".into()));
    }
    Ok(())
}
pub fn matches_filter(full: &str, filter: &str) -> Result<bool> {
    if filter.trim().is_empty() {
        return Ok(true);
    }
    let short = full.split('/').next_back().unwrap_or(full);
    for token in filter
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        let mut pattern = "^".to_owned();
        let mut chars = token.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '*' => pattern.push_str(".*"),
                '?' => pattern.push('.'),
                '[' => {
                    pattern.push('[');
                    if chars.peek() == Some(&'!') {
                        chars.next();
                        pattern.push('^');
                    }
                    let mut closed = false;
                    for c in chars.by_ref() {
                        pattern.push(c);
                        if c == ']' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(PolicyError("Invalid repository filter".into()));
                    }
                }
                _ => pattern.push_str(&regex::escape(&c.to_string())),
            }
        }
        pattern.push('$');
        let re =
            Regex::new(&pattern).map_err(|_| PolicyError("Invalid repository filter".into()))?;
        if re.is_match(full) || re.is_match(short) {
            return Ok(true);
        }
    }
    Ok(false)
}
pub fn audit(content: Option<&str>) -> &'static str {
    let Some(content) = content.filter(|s| !s.is_empty()) else {
        return "unknown";
    };
    if Regex::new(r"(?m)^\s*workflow_dispatch\s*:")
        .unwrap()
        .is_match(content)
        && !content.to_lowercase().contains("bos-workflow-gatekeeper")
    {
        "insecure"
    } else {
        "secure"
    }
}
fn read(http: &impl JsonHttp, path: &str) -> Result<Value> {
    let r = http.request("GET", path, None)?;
    if r.status != 200 {
        return Err(PolicyError(format!(
            "Fanout read failed (HTTP {})",
            r.status
        )));
    }
    Ok(r.body)
}
fn seed(
    http: &impl JsonHttp,
    org: &str,
    repo: &str,
    base: &str,
    workflow: &str,
    source: &str,
) -> Result<String> {
    let branch = format!("chore/seed-{}", workflow.trim_end_matches(".yml"));
    let prs = read(
        http,
        &format!(
            "/repos/{repo}/pulls?state=open&head={}:{}",
            segment(org),
            segment(&branch)
        ),
    )?;
    let prs = prs
        .as_array()
        .ok_or_else(|| PolicyError("Invalid seed PR discovery response".into()))?;
    if let Some(url) = prs.first().and_then(|p| p["html_url"].as_str()) {
        return Ok(format!("seed pull request already open ({url})"));
    }
    let reference = read(
        http,
        &format!("/repos/{repo}/git/ref/heads/{}", segment(base)),
    )?;
    let sha = reference["object"]["sha"]
        .as_str()
        .filter(|s| refs::immutable_sha(s))
        .ok_or_else(|| PolicyError("Cannot read default branch SHA".into()))?;
    let response = http.request(
        "POST",
        &format!("/repos/{repo}/git/refs"),
        Some(&json!({"ref":format!("refs/heads/{branch}"),"sha":sha})),
    )?;
    if response.status != 201 && response.status != 422 {
        return Err(PolicyError("Seed branch creation rejected".into()));
    }
    if response.status == 422 {
        read(
            http,
            &format!("/repos/{repo}/git/ref/heads/{}", segment(&branch)),
        )?;
    }
    let destination = format!(".github/workflows/{workflow}");
    let current = http.request(
        "GET",
        &format!(
            "/repos/{repo}/contents/{destination}?ref={}",
            segment(&branch)
        ),
        None,
    )?;
    if current.status != 200 && current.status != 404 {
        return Err(PolicyError("Cannot inspect seed branch file".into()));
    }
    let mut payload = json!({"message":format!("chore: install {workflow} from the automation hub"),
        "content":base64::engine::general_purpose::STANDARD.encode(source),"branch":branch});
    if let Some(sha) = current.body["sha"].as_str().filter(|s| !s.is_empty()) {
        payload["sha"] = json!(sha);
    }
    let response = http.request(
        "PUT",
        &format!("/repos/{repo}/contents/{destination}"),
        Some(&payload),
    )?;
    if ![200, 201].contains(&response.status) {
        return Err(PolicyError(
            "Seed contents write rejected; workflow-sync needs Contents and Workflows write".into(),
        ));
    }
    let response=http.request("POST",&format!("/repos/{repo}/pulls"),Some(&json!({
        "title":format!("Install {workflow}"),"head":branch,"base":base,
        "body":format!("Installs the organization-managed `{destination}` from [bos-automation-hub](https://github.com/{org}/bos-automation-hub).\n\nThe org fan-out dispatches each repository's own kicker. This PR delivers it once; managed file sync keeps it current.\n\nTo decline hub automation, set the repository variable `AUTO_HUB_SYNC` to `false`.")
    })))?;
    if response.status != 201 {
        return Err(PolicyError(
            "Seed branch exists but PR could not be opened; inspect before retry".into(),
        ));
    }
    let url = response.body["html_url"]
        .as_str()
        .ok_or_else(|| PolicyError("Seed PR outcome unknown".into()))?;
    Ok(format!("seeded (pull request: {url})"))
}
pub fn fanout(
    dispatch: &impl JsonHttp,
    seed_http: Option<&impl JsonHttp>,
    options: &Options,
) -> Result<FanoutReport> {
    if options.kicker != "gatekeeper"
        || !Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
            .unwrap()
            .is_match(&options.organization)
    {
        return Err(PolicyError("Invalid fanout organization/kicker".into()));
    }
    if !options.inputs.is_object() {
        return Err(PolicyError("dispatch_inputs must be a JSON object".into()));
    }
    if !["warn", "block", "off"].contains(&options.audit.as_str()) {
        return Err(PolicyError("Invalid target audit mode".into()));
    }
    let mut candidates = vec![];
    for page in 1..=100 {
        let value = read(
            dispatch,
            &format!("/installation/repositories?per_page=100&page={page}"),
        )?;
        let repos = value["repositories"].as_array().ok_or_else(|| {
            PolicyError("Invalid installation repository discovery response".into())
        })?;
        candidates.extend(
            repos
                .iter()
                .filter(|r| r["owner"]["login"] == options.organization && r["disabled"] != true)
                .cloned(),
        );
        if repos.len() < 100 {
            break;
        }
        if page == 100 {
            return Err(PolicyError(
                "Installation discovery exceeds bounded pagination; no dispatch performed".into(),
            ));
        }
    }
    if candidates.is_empty() {
        return Err(PolicyError(
            "Gatewall installation repository discovery returned zero repositories".into(),
        ));
    }
    let workflow = "bos-universal-gatekeeper-kicker.yml";
    let mut report = FanoutReport {
        targets: vec![],
        dispatched: 0,
        seeded: 0,
        skipped: 0,
        failed: 0,
    };
    for repo in candidates {
        let full = repo["full_name"]
            .as_str()
            .filter(|s| refs::repository(s))
            .ok_or_else(|| PolicyError("Invalid discovered repository name".into()))?;
        if !matches_filter(full, &options.filter)?
            || (!options.include_forks && repo["fork"] == true)
            || (!options.include_archived && repo["archived"] == true)
        {
            continue;
        }
        let mut target = Target {
            repository: full.into(),
            result: String::new(),
            audit: "not_assessed".into(),
        };
        let opt = dispatch.request(
            "GET",
            &format!("/repos/{full}/actions/variables/AUTO_HUB_SYNC"),
            None,
        )?;
        if opt.status == 200 && opt.body["value"] == "false" {
            target.result = "skipped (AUTO_HUB_SYNC=false)".into();
            report.skipped += 1;
            report.targets.push(target);
            continue;
        }
        // This is the source opt-out contract, not an authorization assertion.
        // Missing/error values never become an assessed permission status.
        let available = dispatch.request(
            "GET",
            &format!("/repos/{full}/actions/workflows/{workflow}"),
            None,
        )?;
        if available.status != 200 {
            if available.status != 404 {
                target.result = "skipped (workflow discovery not assessed)".into();
                report.skipped += 1;
            } else if let (Some(source), Some(seed_http)) = (&options.seed_source, seed_http) {
                let base = repo["default_branch"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| PolicyError("Target default branch missing".into()))?;
                if options.dry_run {
                    target.result = format!("would seed {workflow} into `{base}`");
                    report.seeded += 1;
                } else {
                    match seed(
                        seed_http,
                        &options.organization,
                        full,
                        base,
                        workflow,
                        source,
                    ) {
                        Ok(result) => {
                            target.result = result;
                            report.seeded += 1;
                        }
                        Err(_) => {
                            target.result =
                                "warning: seed failed; inspect partial branch/PR state".into();
                            report.skipped += 1;
                        }
                    }
                }
            } else {
                target.result = format!("skipped (no {workflow})");
                report.skipped += 1;
            }
            report.targets.push(target);
            continue;
        }
        let base = repo["default_branch"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PolicyError("Target default branch missing".into()))?;
        if options.audit != "off" {
            let content = dispatch.request(
                "GET",
                &format!(
                    "/repos/{full}/contents/.github/workflows/{workflow}?ref={}",
                    segment(base)
                ),
                None,
            );
            let decoded = content
                .ok()
                .filter(|r| r.status == 200)
                .and_then(|r| {
                    r.body["content"]
                        .as_str()
                        .map(|s| s.split_whitespace().collect::<String>())
                })
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
                .and_then(|b| String::from_utf8(b).ok());
            target.audit = audit(decoded.as_deref()).into();
            if target.audit == "insecure" && options.audit == "block" {
                target.result = "blocked (workflow_dispatch without detected gatekeeper)".into();
                report.skipped += 1;
                report.targets.push(target);
                continue;
            }
        }
        if options.dry_run {
            target.result = "would dispatch".into();
            report.dispatched += 1;
        } else {
            let response = dispatch.request(
                "POST",
                &format!("/repos/{full}/actions/workflows/{workflow}/dispatches"),
                Some(&json!({"ref":base,"inputs":options.inputs})),
            );
            if response.is_ok_and(|r| r.status == 204) {
                target.result = "dispatched (queued, not execution success)".into();
                report.dispatched += 1;
            } else {
                target.result = "dispatch failed or outcome unknown; inspect before retry".into();
                report.failed += 1;
            }
        }
        report.targets.push(target);
    }
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_filters_and_heuristic_truth() {
        assert!(matches_filter("org/one", "two, o*").unwrap());
        assert!(!matches_filter("org/one", "other/*").unwrap());
        assert_eq!(audit(None), "unknown");
        assert_eq!(audit(Some("on:\n  workflow_dispatch:\n")), "insecure");
        assert_eq!(
            audit(Some("workflow_dispatch:\n# bos-workflow-gatekeeper")),
            "secure"
        );
        assert!(
            allowed(
                &json!({"organization":{"kicker_fanout":{"enabled_kickers":["other"]}}}),
                "gatekeeper"
            )
            .is_err()
        );
    }
}
