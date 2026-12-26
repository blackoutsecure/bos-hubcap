use crate::{Command, CommandOutput, Result, container_publication::RetryClock};
use automation_domain::PolicyError;
use serde_json::Value;
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn bounded_integer(value: &str, min: u64, max: u64) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error("Retry setting must be an unsigned integer"));
    }
    let n = value
        .parse::<u64>()
        .map_err(|_| error("Retry setting is out of range"))?;
    if !(min..=max).contains(&n) {
        return Err(error("Retry setting is outside its permitted bounds"));
    }
    Ok(n)
}
pub fn credentials(repo: &str, user: &str, password: &str) -> Result<()> {
    for value in [repo, user, password] {
        if value.is_empty() || value.chars().any(char::is_whitespace) {
            return Err(error(
                "Scout repository and credentials must be nonempty without whitespace",
            ));
        }
    }
    if !regex::Regex::new(r"^[a-z0-9]+([._-][a-z0-9]+)*/[a-z0-9]+([._-][a-z0-9]+)*$")
        .unwrap()
        .is_match(repo)
    {
        return Err(error("Invalid Scout namespace/repository"));
    }
    Ok(())
}
pub fn transient(text: &str) -> bool {
    if regex::Regex::new(r"(?i)\b(401|403|404)\b|unauthoriz|forbidden|permission denied|not found")
        .unwrap()
        .is_match(text)
    {
        return false;
    }
    regex::Regex::new(r"(?i)\b50[234]\b|bad gateway|service unavailable|gateway timeout|temporarily unavailable|connection reset|connection refused|i/o timeout|\bEOF\b|context deadline exceeded").unwrap().is_match(text)
}
fn retry(
    port: &impl RetryClock,
    args: Vec<String>,
    attempts: u64,
    delay: u64,
) -> Result<CommandOutput> {
    let mut result = None;
    for attempt in 1..=attempts {
        let r = port.run(&Command::Argv(args.clone()), "Fixed Docker Scout CLI")?;
        let again =
            !r.success && transient(&format!("{}\n{}", r.stdout, r.stderr)) && attempt < attempts;
        result = Some(r);
        if !again {
            break;
        }
        port.wait(delay)?;
    }
    result.ok_or_else(|| error("No Docker Scout attempt was assessed"))
}
pub fn enroll(
    port: &impl RetryClock,
    repo: &str,
    attempts: u64,
    delay: u64,
) -> Result<&'static str> {
    credentials(repo, "validation", "validation")?;
    if !(1..=10).contains(&attempts) || !(1..=300).contains(&delay) {
        return Err(error("Invalid Scout retry bounds"));
    }
    let (org, name) = repo.split_once('/').unwrap();
    let probe = retry(
        port,
        ["docker", "scout", "repo", "list", "--org", org]
            .map(str::to_owned)
            .to_vec(),
        attempts,
        delay,
    )?;
    if probe.success
        && probe
            .stdout
            .lines()
            .skip(1)
            .any(|line| line.split_whitespace().next() == Some(name))
    {
        return Ok("already enabled");
    }
    if !retry(
        port,
        ["docker", "scout", "repo", "enable", "--org", org, repo]
            .map(str::to_owned)
            .to_vec(),
        attempts,
        delay,
    )?
    .success
    {
        return Err(error(
            "Docker Scout enrollment failed; no enabled state was acknowledged",
        ));
    }
    Ok("enabled")
}
pub fn enrollment_summary(repo: &str, state: &str, outcome: &str) -> String {
    let state = if ["enabled", "already enabled"].contains(&state) {
        state
    } else {
        "unknown"
    };
    let outcome = match outcome {
        "" => "skipped",
        "success" | "failure" | "cancelled" | "skipped" => outcome,
        _ => "unknown",
    };
    format!(
        "## Docker Scout repository enrollment\n\n| Field | Value |\n|-------|-------|\n| Repository | `{}` |\n| State      | `{state}` |\n| Outcome    | `{outcome}` |\n",
        crate::report::cell(repo)
    )
}
pub fn scan_preflight(input: &Value) -> Result<()> {
    let get = |key: &str, default: &str| {
        input
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or(default)
            .to_owned()
    };
    for key in ["DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN"] {
        let v = get(key, "");
        if v.is_empty() || v.chars().any(char::is_whitespace) {
            return Err(error(
                "Scout requires whitespace-free Docker Hub credentials",
            ));
        }
    }
    let command = get("COMMAND", "cves");
    if command.contains(['\n', '\r']) {
        return Err(error("Scout command list must be single-line"));
    }
    let commands = command
        .split(',')
        .map(|s| s.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .collect::<Vec<_>>();
    for c in &commands {
        if ![
            "quickview",
            "cves",
            "compare",
            "recommendations",
            "sbom",
            "environment",
        ]
        .contains(&c.as_str())
        {
            return Err(error(
                "Scout command is empty or outside the published allowlist",
            ));
        }
    }
    let to = get("TO", "");
    let to_env = get("TO_ENV", "");
    let latest = get("TO_LATEST", "false");
    let org = get("ORGANIZATION", "");
    let env = get("ENVIRONMENT", "");
    if commands.iter().any(|v| v == "compare") {
        if usize::from(!to.is_empty())
            + usize::from(!to_env.is_empty())
            + usize::from(latest == "true")
            != 1
        {
            return Err(error("Scout compare requires exactly one target"));
        }
        if (!to_env.is_empty() || latest == "true") && org.is_empty() {
            return Err(error(
                "Scout environment/latest comparison requires organization",
            ));
        }
    }
    if commands.iter().any(|v| v == "environment") && (env.is_empty() || org.is_empty()) {
        return Err(error(
            "Scout environment recording requires environment and organization",
        ));
    }
    let slug = regex::Regex::new(r"^[a-z0-9]+([._-][a-z0-9]+)*$").unwrap();
    for v in [&to_env, &org, &env] {
        if !v.is_empty() && !slug.is_match(v) {
            return Err(error("Invalid Scout environment or organization slug"));
        }
    }
    let platform = get("PLATFORM", "");
    if !platform.is_empty()
        && !regex::Regex::new(r"^[a-z0-9]+(/[a-z0-9_]+){1,2}$")
            .unwrap()
            .is_match(&platform)
    {
        return Err(error("Invalid Scout platform"));
    }
    for (key, default, allowed) in [
        (
            "SEVERITIES",
            "critical,high",
            &["critical", "high", "medium", "low", "unspecified"][..],
        ),
        ("EXIT_ON", "", &["vulnerability", "policy"][..]),
    ] {
        let value = get(key, default);
        if !value.is_empty() {
            for v in value.split(',') {
                let v = v
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_lowercase();
                if !allowed.contains(&v.as_str()) {
                    return Err(error("Empty or invalid Scout severity/exit condition"));
                }
            }
        }
    }
    for (key, default) in [
        ("ONLY_FIXED", "false"),
        ("ONLY_UNFIXED", "false"),
        ("ONLY_CISA_KEV", "false"),
        ("IGNORE_BASE", "false"),
        ("IGNORE_UNCHANGED", "true"),
        ("EXIT_CODE", "false"),
        ("SARIF_UPLOAD", "true"),
        ("SUMMARY", "true"),
        ("WRITE_COMMENT", "true"),
        ("KEEP_PREVIOUS_COMMENTS", "false"),
        ("SKIP_LOGIN", "false"),
        ("TO_LATEST", "false"),
    ] {
        crate::delivery_files::boolean(&get(key, default))?;
    }
    let sarif = get("SARIF_FILE", "");
    if sarif.starts_with('/') || sarif.contains("..") || sarif.contains(['\n', '\r']) {
        return Err(error("SARIF path must stay repository-relative"));
    }
    let category = get("SARIF_CATEGORY", "docker-scout");
    if !category.is_empty()
        && !regex::Regex::new(r"^[A-Za-z0-9._/-]+$")
            .unwrap()
            .is_match(&category)
    {
        return Err(error("Invalid SARIF category"));
    }
    let user = get("REGISTRY_USERNAME", "");
    let password = get("REGISTRY_PASSWORD", "");
    if !user.is_empty() || !password.is_empty() {
        for value in [user, password, get("REGISTRY", "")] {
            if value.is_empty() || value.chars().any(char::is_whitespace) {
                return Err(error(
                    "Extra registry login requires a complete whitespace-free host and credential pair",
                ));
            }
        }
    }
    Ok(())
}
pub fn plugin_asset(os: &str, arch: &str) -> Result<(&'static str, &'static str)> {
    // Official docker/scout-cli v1.29.0 release metadata, verified 2026-11-10.
    match (os, arch) {
        ("linux", "x86_64") => Ok((
            "docker-scout_1.29.0_linux_amd64.tar.gz",
            "9157cdc9372b478a8cd51dd53f5e9c74a7e34056ea291c65520bf76016fa72f4",
        )),
        ("linux", "aarch64") => Ok((
            "docker-scout_1.29.0_linux_arm64.tar.gz",
            "bcb16a65b7266413fea05e9dc352159485609e62a6cbd049207118b0aa7d8611",
        )),
        ("macos", "x86_64") => Ok((
            "docker-scout_1.29.0_darwin_amd64.tar.gz",
            "51dff93ad721b7fe174b083bf9b6579814d7297c43458ecf14c7c55cbebb2c5d",
        )),
        ("macos", "aarch64") => Ok((
            "docker-scout_1.29.0_darwin_arm64.tar.gz",
            "ac0eda010e3ac15c53a8beb3537d068565ab8109a4621273938038acac47e8ba",
        )),
        _ => Err(error("Unsupported pinned Scout CLI platform")),
    }
}
