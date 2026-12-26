use crate::{Command, CommandRunner, JsonHttp, Result, workflow_runtime::value};
use automation_domain::PolicyError;
use serde_json::{Value, json};
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn artifact_tag(
    override_tag: &str,
    event: &str,
    ref_type: &str,
    ref_name: &str,
    release_tag: &str,
) -> Result<Value> {
    let (tag, source) = if !override_tag.is_empty() {
        (override_tag, "input")
    } else {
        match event {
            "push" if ref_type == "tag" => (ref_name, "push.tag"),
            "release" => (release_tag, "release.event"),
            _ => return Err(error("Explicit release tag is required for this event")),
        }
    };
    if tag.chars().any(|c| ['\n', '\r', '\t', ' '].contains(&c))
        || !regex::Regex::new(r"^v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.+-]+)?$")
            .unwrap()
            .is_match(tag)
    {
        return Err(error("Invalid artifact SemVer tag"));
    }
    Ok(json!({"value":tag,"version":tag.strip_prefix('v').unwrap_or(tag),"source":source}))
}
pub fn leaf_preflight(tag: &str, pre: &str, latest: &str) -> Result<()> {
    if tag.is_empty() || tag.contains(['\n', '\r', '\t', ' ']) {
        return Err(error("Release tag must be nonempty without whitespace"));
    }
    if !pre.is_empty() {
        crate::delivery_files::boolean(pre)?;
    }
    if !["true", "false", "legacy"].contains(&latest) {
        return Err(error("make_latest must be true, false, or legacy"));
    }
    Ok(())
}
pub fn prerelease(explicit: &str, automatic: &str) -> Result<String> {
    let value = if explicit.is_empty() {
        automatic
    } else {
        explicit
    };
    crate::delivery_files::boolean(value)?;
    Ok(value.into())
}
pub fn source_release(
    http: &impl JsonHttp,
    repo: &str,
    branch: &str,
    enabled: &str,
    age: &str,
    now: i64,
) -> Result<Option<String>> {
    if !crate::delivery_files::boolean(enabled)? {
        return Ok(None);
    }
    let age = crate::scanner_admission::bounded_integer(age, 1, 8760)?;
    let cutoff = now - (age * 3600) as i64;
    if !regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
        .unwrap()
        .is_match(repo)
        || branch.is_empty()
        || branch.contains(['\n', '\r'])
    {
        return Err(error("Invalid source release repository/branch identity"));
    }
    let response = http.request("GET", &format!("/repos/{repo}/releases?per_page=30"), None)?;
    if response.status != 200 {
        return Err(error("Source release inventory Not Assessed"));
    }
    let releases = response
        .body
        .as_array()
        .ok_or_else(|| error("Malformed source release inventory"))?;
    let mut candidate = None;
    for release in releases {
        let draft = release["draft"]
            .as_bool()
            .ok_or_else(|| error("Source release draft state Not Assessed"))?;
        let prerelease = release["prerelease"]
            .as_bool()
            .ok_or_else(|| error("Source release prerelease state Not Assessed"))?;
        if draft || prerelease || release["published_at"].is_null() {
            continue;
        }
        let date = release["published_at"]
            .as_str()
            .ok_or_else(|| error("Invalid source release publication time"))?;
        let epoch = chrono::DateTime::parse_from_rfc3339(date)
            .map_err(|_| error("Invalid source release publication time"))?
            .timestamp();
        if epoch >= cutoff {
            candidate = release["tag_name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            break;
        }
    }
    let candidate = candidate.ok_or_else(|| {
        error("No recent published stable source release found within the requested age")
    })?;
    let encode = |s: &str| {
        url::form_urlencoded::byte_serialize(s.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    };
    let response = http.request(
        "GET",
        &format!(
            "/repos/{repo}/compare/{}...{}",
            encode(&candidate),
            encode(branch)
        ),
        None,
    )?;
    if response.status != 200
        || !["ahead", "identical"]
            .iter()
            .any(|s| response.body["status"] == *s)
    {
        return Err(error(
            "Source release is not proven reachable from the selected source branch",
        ));
    }
    Ok(Some(candidate))
}
pub fn promotion_extras(input: &str, dependabot: &str, metadata: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for path in input
        .split(['\n', ' ', '\t'])
        .filter(|p| !p.is_empty() && !p.starts_with('#'))
    {
        if path.starts_with(['/', ':'])
            || path.contains("..")
            || path.contains(['\r', '*', '?', '['])
            || path == ".github/workflows"
            || path.starts_with(".github/workflows/")
        {
            return Err(error(
                "Promotion extra paths must be literal, nonescaping and workflow-free",
            ));
        }
        result.push(path.into());
    }
    if crate::delivery_files::boolean(dependabot)? {
        result.push(".github/dependabot.yml".into());
    }
    if crate::delivery_files::boolean(metadata)? {
        result.extend(
            [
                ".github/CODEOWNERS",
                ".github/FUNDING.yml",
                ".github/SECURITY.md",
                ".github/CONTRIBUTING.md",
                ".github/ISSUE_TEMPLATE",
                ".github/PULL_REQUEST_TEMPLATE.md",
                ".github/PULL_REQUEST_TEMPLATE",
            ]
            .map(str::to_owned),
        );
    }
    Ok(result)
}
pub fn hub_preflight(reference: &str, default: &str) -> Result<()> {
    if reference != "refs/heads/main" || default != "main" {
        return Err(error(
            "Hub releases require the canonical main branch and default main",
        ));
    }
    Ok(())
}
fn query(port: &impl CommandRunner, args: Vec<String>) -> Result<crate::CommandOutput> {
    port.run(&Command::Argv(args), "Hub tag-only release")
}
fn checked(port: &impl CommandRunner, args: Vec<String>) -> Result<crate::CommandOutput> {
    let r = query(port, args)?;
    if !r.success {
        return Err(error("Hub release Git guard failed; inspect before retry"));
    }
    Ok(r)
}
fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).into()).collect()
}
pub fn hub_tag_plan(
    port: &impl CommandRunner,
    tag: &str,
    source: &str,
    major: &str,
    dry: &str,
) -> Result<Vec<Vec<String>>> {
    let major = crate::delivery_files::boolean(major)?;
    let dry = crate::delivery_files::boolean(dry)?;
    if !regex::Regex::new(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$")
        .unwrap()
        .is_match(tag)
        || !regex::Regex::new(r"^[0-9a-f]{40,64}$")
            .unwrap()
            .is_match(source)
    {
        return Err(error(
            "Hub release requires an immutable candidate SHA and v-prefixed SemVer tag",
        ));
    }
    checked(
        port,
        argv(&[
            "git",
            "fetch",
            "origin",
            "refs/heads/main:refs/remotes/origin/main",
            "--tags",
            "--quiet",
        ]),
    )?;
    let remote = checked(port, argv(&["git", "rev-parse", "origin/main"]))?.stdout;
    let head = checked(port, argv(&["git", "rev-parse", "HEAD"]))?.stdout;
    if remote.trim_end_matches('\n') != source || head.trim_end_matches('\n') != source {
        return Err(error(
            "main changed after validation; dispatch a fresh release",
        ));
    }
    let exists = query(
        port,
        vec![
            "git".into(),
            "show-ref".into(),
            "--verify".into(),
            "--quiet".into(),
            format!("refs/tags/{tag}"),
        ],
    )?;
    if exists.success {
        return Err(error("The release tag already exists"));
    }
    if exists.exit_code != Some(1) {
        return Err(error("Release tag existence Not Assessed"));
    }
    if dry {
        return Ok(Vec::new());
    }
    let mut plan = vec![
        argv(&["git", "config", "user.name", "github-actions[bot]"]),
        argv(&[
            "git",
            "config",
            "user.email",
            "41898282+github-actions[bot]@users.noreply.github.com",
        ]),
        vec![
            "git".into(),
            "tag".into(),
            "-a".into(),
            tag.into(),
            "-m".into(),
            format!("release {tag} from main ({source})"),
            source.into(),
        ],
    ];
    if major {
        let major = tag.split('.').next().unwrap();
        plan.push(vec![
            "git".into(),
            "tag".into(),
            "-f".into(),
            major.into(),
            source.into(),
        ]);
        plan.push(vec![
            "git".into(),
            "push".into(),
            "--atomic".into(),
            "origin".into(),
            format!("refs/tags/{tag}"),
            format!("+refs/tags/{major}"),
        ]);
    } else {
        plan.push(vec![
            "git".into(),
            "push".into(),
            "origin".into(),
            format!("refs/tags/{tag}"),
        ]);
    }
    Ok(plan)
}
fn cell(input: &Value, key: &str, default: &str) -> String {
    crate::report::cell(&value(input, key, default))
}
pub fn hub_summary(tag: &str, source: &str, dry: &str) -> String {
    format!(
        "## Hub release\n\n| Field | Value |\n|-------|-------|\n| main commit | `{}` |\n| tag | `{}` |\n| dry run | `{}` |\n",
        crate::report::cell(source),
        crate::report::cell(tag),
        crate::report::cell(dry)
    )
}
pub fn leaf_summary(input: &Value) -> String {
    let outcome = value(input, "RELEASE_OUTCOME", "unknown");
    let id = value(input, "RELEASE_ID", "n/a");
    let url = value(input, "RELEASE_URL", "n/a");
    let assessed = outcome == "success"
        && id.parse::<u64>().is_ok_and(|n| n > 0)
        && url::Url::parse(&url).is_ok_and(|u| {
            u.scheme() == "https" && u.username().is_empty() && u.password().is_none()
        });
    format!(
        "## GitHub Release\n\n| Field | Value |\n|-------|-------|\n| Tag | `{}` |\n| Release ID | `{}` |\n| URL | {} |\n| Pre-release | `{}` |\n| Outcome | {} |\n",
        cell(input, "TAG_NAME", ""),
        crate::report::cell(&id),
        crate::report::cell(&url),
        cell(input, "PRERELEASE", ""),
        if assessed {
            "success".into()
        } else {
            format!("{} — Not Assessed", crate::report::cell(&outcome))
        }
    )
}
pub fn promotion_summary(input: &Value) -> String {
    let tag = cell(input, "TAG_NAME", "");
    let previous = cell(input, "PREVIOUS_TAG", "");
    let automatic = value(input, "AUTO_RESOLVED", "") == "true";
    let tag = if automatic && !previous.is_empty() {
        format!("`{tag}` _(auto-resolved: patch-bump from `{previous}`)_")
    } else if automatic {
        format!("`{tag}` _(auto-resolved: first release, no prior tags)_")
    } else {
        format!("`{tag}`")
    };
    let promoted = value(input, "PROMOTED", "") == "true"
        && value(input, "PROMOTE_OUTCOME", "unknown") == "success";
    let mut result = format!(
        "## Release promote\n\n| Field | Value |\n|-------|-------|\n| Source branch | `{}` |\n| Target branch | `{}` |\n| Source SHA | `{}` |\n| Target SHA | `{}` |\n| Tag | {tag} |\n| Promoted | `{}` |\n| Dry run | `{}` |\n| Publication | {} |\n",
        cell(input, "SOURCE_BRANCH", ""),
        cell(input, "TARGET_BRANCH", ""),
        cell(input, "SOURCE_SHA", "n/a"),
        cell(input, "TARGET_SHA", "n/a"),
        cell(input, "PROMOTED", "unknown"),
        cell(input, "DRY_RUN", ""),
        if promoted {
            "acknowledged"
        } else {
            "Not Assessed (or deliberate dry-run); no applied claim"
        }
    );
    let violations = value(input, "REMOVED_VIOLATIONS", "");
    if !violations.is_empty() {
        result.push_str("\n### ⚠️ Marketplace violations reported\n\nReview the platform-level ruleset and actual promotion outcome. See `scripts/marketplace-repo/` in the hub.\n\n```\n");
        result.push_str(&crate::report::redact(&violations, "***").replace("```", "\\`\\`\\`"));
        result.push_str("\n```\n");
    }
    let paths = value(input, "REMOVED_PATHS", "");
    if !paths.is_empty() {
        result.push_str(&format!("\n### Files reported removed ({})\n\n<details><summary>Show removed paths</summary>\n\n```\n{}\n```\n</details>\n",paths.lines().filter(|s|!s.is_empty()).count(),crate::report::redact(&paths,"***").replace("```","\\`\\`\\`")));
    }
    result
}
