use crate::{Workspace, env, http::Github, output};
use automation_application::{
    Command, CommandOutput, CommandRunner, JsonHttp, workflow_runtime as policy,
};
use serde_json::{Value, json};
use std::{
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
pub const OPERATIONS: &[&str] = &[
    "security-settings",
    "security-findings",
    "sync-capability",
    "sync-global-config",
    "sync-findings",
    "node-install",
    "node-eslint",
    "node-prettier",
    "python-packages",
    "pytest-if-present",
    "shell-tooling",
    "shellcheck",
    "bats",
    "pr-title-types",
    "remediation-summary",
    "action-pytest",
    "smoke-output",
    "failure-summary",
    "playwright-browsers",
    "playwright-tests",
    "codeql-languages",
    "codeql-summary",
    "artifact-release-tag",
    "source-release-gate",
    "promotion-extras",
    "promotion-summary",
    "hub-release-preflight",
    "hub-release-tag",
    "github-release-preflight",
    "prerelease-flag",
    "github-release-summary",
    "marketplace-name",
    "marketplace-preview-summary",
    "marketplace-guard-ref",
    "marketplace-guard-summary",
    "monitor-preflight",
    "monitor-dispatch",
    "monitor-message",
    "monitor-summary",
    "metadata-token",
    "gate-level",
    "push-path-filter",
    "kicker-dispatch",
    "kicker-validate-route",
    "kicker-route-verdict",
    "hub-sync-propagate",
    "gatewall-smoke",
    "release-readiness-findings",
];
fn raw(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
fn env_values(keys: &[&str]) -> Value {
    keys.iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).into(), json!(v))))
        .collect::<serde_json::Map<_, _>>()
        .into()
}
fn document(name: &str, empty_default: bool) -> crate::error::Result<Value> {
    let raw = raw(name, if empty_default { "{}" } else { "" });
    let value: Value = serde_json::from_str(if empty_default && raw.is_empty() {
        "{}"
    } else {
        &raw
    })
    .map_err(|_| crate::error::message!("Invalid {name} JSON"))?;
    if !value.is_object() {
        crate::error::bail!("{name} must be a JSON object");
    }
    Ok(value)
}
fn safe(value: &str) -> String {
    let mut value = automation_application::report::redact(value, "***");
    for (name, secret) in std::env::vars() {
        if !secret.is_empty()
            && ["TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY", "API_KEY"]
                .iter()
                .any(|k| name.to_uppercase().contains(k))
        {
            value = value.replace(&secret, "***");
        }
    }
    value
}
fn command(args: Vec<String>) -> crate::error::Result<CommandOutput> {
    let result = Workspace(std::env::current_dir()?)
        .run(&Command::Argv(args), "Repository-specific validation")?;
    for text in [&result.stdout, &result.stderr] {
        if !text.trim().is_empty() {
            println!(
                "{}",
                automation_application::report::annotation(&safe(text))
            );
        }
    }
    Ok(result)
}
fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).into()).collect()
}
fn code(result: &CommandOutput) -> u8 {
    if result.success {
        0
    } else {
        result
            .exit_code
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| *n > 0)
            .unwrap_or(1)
    }
}
fn required(args: Vec<String>) -> crate::error::Result<()> {
    let result = command(args)?;
    if !result.success {
        crate::error::bail!(
            "Consumer tool failed (exit {}); no assessment success is implied",
            code(&result)
        );
    }
    Ok(())
}
fn walk(
    root: &Path,
    relative: &Path,
    files: &mut Vec<String>,
    skip: fn(&str, usize) -> bool,
    depth: usize,
) -> crate::error::Result<()> {
    if depth > 64 || files.len() > 100_000 {
        crate::error::bail!("Consumer source inventory exceeded its depth/file budget");
    }
    for entry in std::fs::read_dir(root.join(relative))? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| crate::error::message!("Source filename is not valid text"))?;
        if kind.is_dir() {
            if !skip(name, depth) {
                walk(root, &relative.join(name), files, skip, depth + 1)?;
            }
        } else {
            files.push(relative.join(name).to_string_lossy().into());
        }
    }
    Ok(())
}
fn findings_outputs(result: Value) -> crate::error::Result<()> {
    for (key, value) in result.as_object().unwrap() {
        if ["findings", "context_rows"].contains(&key.as_str()) {
            output(key, &serde_json::to_string(value)?, Some("__BOS_EOF__"))?;
        } else {
            output(
                key,
                value
                    .as_str()
                    .ok_or_else(|| crate::error::message!("Invalid report output type"))?,
                None,
            )?;
        }
    }
    Ok(())
}
fn security_settings() -> crate::error::Result<u8> {
    let root = PathBuf::from(env("GITHUB_WORKSPACE", "."));
    let mut files = Vec::new();
    walk(
        &root,
        Path::new(""),
        &mut files,
        |name, _| policy::ignored(name),
        0,
    )?;
    let input = env_values(&[
        "EVENT_NAME",
        "CONFIG_AUTHORITATIVE",
        "INPUT_ENABLE_LINT",
        "INPUT_ENABLE_NODE_LINT",
        "INPUT_NODE_VERSION",
        "INPUT_ENABLE_PYTHON_LINT",
        "INPUT_PYTHON_VERSION",
        "INPUT_ENABLE_SHELL_LINT",
        "INPUT_ENABLE_DEPENDENCY_REVIEW",
        "INPUT_ENABLE_CODE_SCAN",
        "INPUT_ENABLE_PINNED_ACTIONS",
        "INPUT_ENABLE_PR_TITLE",
        "INPUT_PR_TITLE_TYPES",
        "INPUT_ENABLE_README",
        "INPUT_README_PROFILE",
        "INPUT_CODE_SCAN_FAIL_ON",
        "INPUT_CODE_SCAN_HTTP_TIMEOUT",
    ]);
    output(
        "gate",
        &serde_json::to_string(&policy::security_settings(
            &document("CONFIG", false)?,
            &input,
            &files,
        )?)?,
        Some("__BOS_GATE__"),
    )?;
    Ok(0)
}
fn security_findings() -> crate::error::Result<u8> {
    let input = env_values(&[
        "R_CONFIG",
        "R_LINT",
        "R_NODE",
        "R_PYTHON",
        "R_SHELL",
        "R_DEPREVIEW",
        "R_CODESCAN",
        "R_PINNED",
        "R_README",
        "R_PRTITLE",
        "A_NODE",
        "A_PYTHON",
        "A_SHELL",
    ]);
    findings_outputs(policy::security_findings(
        &input,
        &document("ORG", true)?,
        &document("GATE", true)?,
        &document("CONFIG", true)?,
    )?)?;
    Ok(0)
}
fn sync_capability() -> crate::error::Result<u8> {
    if !["commit", "check"].contains(&env("MODE", "commit").as_str()) {
        crate::error::bail!("Managed sync mode must be commit or check before reconciliation");
    }
    let available =
        raw("HAS_WORKFLOW_APP", "false") == "true" || raw("HAS_WORKFLOW_PAT", "false") == "true";
    output("has_token", &available.to_string(), None)?;
    Ok(0)
}
fn sync_global() -> crate::error::Result<u8> {
    let root = std::env::current_dir()?.join("hub-source");
    let path = root.join("sync-files/config/managed-file-sync-global-config.json");
    if !path.is_file() {
        let result = Workspace(root).run(
            &Command::Argv(argv(&[
                "git",
                "show",
                "HEAD:sync-files/config/managed-file-sync-global-config.json",
            ])),
            "Canonical sync config read",
        )?;
        if !result.success {
            crate::error::bail!("Canonical managed sync configuration unavailable");
        }
        crate::write(&path, &result.stdout)?;
    }
    if std::fs::metadata(path)?.len() == 0 {
        crate::error::bail!("Canonical managed sync configuration is empty");
    }
    Ok(0)
}
fn sync_findings() -> crate::error::Result<u8> {
    findings_outputs(policy::sync_findings(
        &env_values(&[
            "MODE",
            "SYNC_RESULT",
            "CHANGED",
            "CHANGED_FILES",
            "COMMIT_SHA",
            "HAS_SYNC_TOKEN",
            "RUNS_ON",
        ]),
        &document("CONFIG", true)?,
        &document("REPORTING", true)?,
    )?)?;
    Ok(0)
}
fn node_scripts() -> crate::error::Result<Value> {
    let raw = std::fs::read_to_string("package.json").map_err(|_| {
        crate::error::message!("Node package metadata is missing; lint coverage Not Assessed")
    })?;
    let package: Value = serde_json::from_str(&raw)
        .map_err(|_| crate::error::message!("Node package metadata is malformed"))?;
    let scripts = package.get("scripts").cloned().unwrap_or_else(|| json!({}));
    if !scripts.is_object() {
        crate::error::bail!("Node script map is malformed");
    }
    Ok(scripts)
}
fn node_install() -> crate::error::Result<u8> {
    Ok(code(&command(argv(
        if Path::new("package-lock.json").is_file() {
            &["npm", "ci"]
        } else {
            &["npm", "install"]
        },
    ))?))
}
fn node_eslint() -> crate::error::Result<u8> {
    let scripts = node_scripts()?;
    if scripts.get("lint").is_none() {
        output("assessed", "false", None)?;
        println!("::notice::No lint script; ESLint Not Assessed.");
        return Ok(0);
    }
    output("assessed", "true", None)?;
    let result = command(argv(&["npm", "run", "lint", "--", "--max-warnings=0"]))?;
    if result.success {
        Ok(0)
    } else {
        Ok(code(&command(argv(&["npm", "run", "lint"]))?))
    }
}
fn node_prettier() -> crate::error::Result<u8> {
    let scripts = node_scripts()?;
    if scripts.get("format").is_none() {
        output("assessed", "false", None)?;
        println!("::notice::No format script; Prettier Not Assessed.");
        return Ok(0);
    }
    output("assessed", "true", None)?;
    Ok(code(&command(argv(&[
        "npx",
        "prettier",
        "--check",
        "**/*.{js,json,md,yml,yaml}",
        "--ignore-path",
        ".gitignore",
    ]))?))
}
fn python_packages() -> crate::error::Result<u8> {
    let packages = policy::packages(&document("PACKAGE_CONFIG", false)?)?;
    required(argv(&[
        "python",
        "-m",
        "pip",
        "install",
        "--upgrade",
        "pip",
    ]))?;
    let mut args = argv(&["python3", "-m", "pip", "install"]);
    args.extend(packages);
    Ok(code(&command(args)?))
}
fn pytest_optional() -> crate::error::Result<u8> {
    if !Path::new("test").is_dir() && !Path::new("tests").is_dir() {
        output("assessed", "false", None)?;
        println!("::notice::No test/ or tests/; pytest Not Assessed.");
        return Ok(0);
    }
    output("assessed", "true", None)?;
    Ok(code(&command(argv(&["pytest", "-q"]))?))
}
fn shell_tooling() -> crate::error::Result<u8> {
    required(argv(&["sudo", "apt-get", "update"]))?;
    let mut args = argv(&["sudo", "apt-get", "install", "-y"]);
    if document("GATE", false)?["enable_lint"] != true {
        args.push("shellcheck".into());
    }
    args.push("bats".into());
    Ok(code(&command(args)?))
}
fn shellcheck() -> crate::error::Result<u8> {
    let mut files = Vec::new();
    walk(
        &std::env::current_dir()?,
        Path::new(""),
        &mut files,
        |name, depth| depth == 0 && name == ".github",
        0,
    )?;
    files.retain(|p| p.ends_with(".sh") && Path::new(p).is_file() && !Path::new(p).is_symlink());
    files.sort();
    if files.is_empty() {
        output("assessed", "false", None)?;
        println!("::notice::No shell files outside .github; ShellCheck Not Assessed.");
        return Ok(0);
    }
    output("assessed", "true", None)?;
    let mut args = argv(&["shellcheck"]);
    args.extend(files);
    Ok(code(&command(args)?))
}
fn bats() -> crate::error::Result<u8> {
    let mut files = Vec::new();
    for directory in ["test", "tests"] {
        if Path::new(directory).is_dir() {
            walk(
                &std::env::current_dir()?,
                Path::new(directory),
                &mut files,
                |_, _| false,
                0,
            )?;
        }
    }
    files.retain(|p| p.ends_with(".bats") && Path::new(p).is_file() && !Path::new(p).is_symlink());
    files.sort();
    if files.is_empty() {
        output("assessed", "false", None)?;
        println!("::notice::No Bats tests; Bats Not Assessed.");
        return Ok(0);
    }
    output("assessed", "true", None)?;
    let mut args = argv(&["bats"]);
    args.extend(files);
    Ok(code(&command(args)?))
}
fn remediation_summary() -> crate::error::Result<u8> {
    let raw = raw("REPORT", "");
    let report: Value = serde_json::from_str(&raw)
        .map_err(|_| crate::error::message!("Malformed remediation report"))?;
    let mut markdown="## Code-scanning remediation reconciliation\n\nNotify-only mode: existing matching PRs are linked; no PRs are created.\n\n```json\n".to_owned();
    markdown.push_str(
        &safe(&serde_json::to_string_pretty(&report)?).replace("```", "\\u0060\\u0060\\u0060"),
    );
    markdown.push_str("\n```\n");
    summary(&markdown)?;
    Ok(0)
}
fn summary(value: &str) -> crate::error::Result<()> {
    let path = raw("GITHUB_STEP_SUMMARY", "");
    if path.is_empty() {
        crate::error::bail!("GITHUB_STEP_SUMMARY is required");
    }
    crate::append(&path, value)
}
fn action_pytest() -> crate::error::Result<u8> {
    let config = document("ACTION_TEST", false)?;
    let mut args = argv(&["pytest"]);
    args.extend(policy::words(&policy::value(&config, "pytest_args", "-q"))?);
    let result = command(args)?;
    let log = format!("{}{}", result.stdout, result.stderr);
    crate::write(
        Path::new(&env("RUNNER_TEMP", &std::env::temp_dir().to_string_lossy()))
            .join("pytest-output.txt"),
        &safe(&log),
    )?;
    Ok(code(&result))
}
fn smoke_output() -> crate::error::Result<u8> {
    if raw("SMOKE_OUTPUT_VALUE", "").is_empty() {
        crate::error::bail!("Action under test did not produce its configured nonempty output");
    }
    println!("Configured action output is nonempty (value not logged).");
    Ok(0)
}
fn playwright_browsers() -> crate::error::Result<u8> {
    let value: Value = serde_json::from_str(&raw("PLAYWRIGHT_BROWSERS", ""))
        .map_err(|_| crate::error::message!("Invalid Playwright browser JSON"))?;
    let mut args = argv(&["npm", "exec", "--", "playwright", "install", "--with-deps"]);
    args.extend(policy::browsers(&value)?);
    Ok(code(&command(args)?))
}
fn playwright_tests() -> crate::error::Result<u8> {
    let script = raw("PLAYWRIGHT_TEST_SCRIPT", "");
    if script.is_empty() || script.starts_with('-') || script.contains(['\n', '\r']) {
        crate::error::bail!("Invalid literal Playwright npm test script");
    }
    Ok(code(&command(vec!["npm".into(), "run".into(), script])?))
}
fn failure_summary() -> crate::error::Result<u8> {
    let mut cells = Vec::new();
    if let Ok(entries) = std::fs::read_dir("failures") {
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name
                .to_str()
                .and_then(|s| s.strip_prefix("pytest-failure-"))
            else {
                continue;
            };
            let path = entry.path().join("pytest-output.txt");
            let text = (|| -> crate::error::Result<String> {
                if path.is_symlink() {
                    crate::error::bail!("Failure log symlink rejected");
                }
                let mut file = std::fs::File::open(path)?;
                let n = file.metadata()?.len();
                file.seek(SeekFrom::Start(n.saturating_sub(2000)))?;
                let mut bytes = Vec::new();
                file.take(2000).read_to_end(&mut bytes)?;
                Ok(safe(&String::from_utf8_lossy(&bytes)))
            })()
            .unwrap_or_else(|_| "(no log captured)".into());
            cells.push((name.to_owned(), text));
            if cells.len() > 100 {
                crate::error::bail!("Failure triage exceeds 100-cell budget");
            }
        }
    }
    cells.sort_by(|a, b| a.0.cmp(&b.0));
    let model = match raw("AI_MODEL", "").as_str() {
        "" | "auto" => env(
            "GITHUB_MODELS_MODEL_ACTION_TEST",
            &env("GITHUB_MODELS_MODEL", "openai/gpt-4o-mini"),
        ),
        other => other.into(),
    };
    let result = policy::failure_summary(
        &Github::models(&raw("GH_TOKEN", ""))?,
        &cells,
        raw("AI_ENABLED", "false") == "true",
        &model,
    )?;
    summary(&result)?;
    Ok(0)
}
fn codeql_languages() -> crate::error::Result<u8> {
    let workflows = std::fs::read_dir(".github/workflows")
        .ok()
        .is_some_and(|entries| {
            entries.filter_map(std::result::Result::ok).any(|e| {
                e.path()
                    .extension()
                    .is_some_and(|s| s == "yml" || s == "yaml")
            })
        });
    let repo = raw("REPO", "");
    let result = policy::codeql_languages(
        &Github::new(&raw("GH_TOKEN", ""))?,
        &repo,
        &raw("INPUT_LANGUAGES", ""),
        workflows,
    )?;
    if result.default_owned {
        let markdown = format!(
            "## CodeQL advanced workflow skipped\n\nGitHub CodeQL **default setup** already owns scanning for `{}`.\n\nCurrent languages: `{}`.\n\nKeep default setup if intended. To use this advanced workflow, disable default setup at **Settings → Code security → Code scanning → CodeQL → Disable**. Do not run mutually exclusive upload models together.\n",
            automation_application::report::cell(&repo),
            automation_application::report::cell(&result.default_languages)
        );
        summary(&markdown)?;
        eprintln!(
            "::warning::CodeQL advanced path deliberately skipped because default setup owns this repository. No new analysis is claimed."
        );
    } else if result.warning {
        eprintln!(
            "::warning::Default-setup state Not Assessed; continuing explicit advanced analysis, not claiming default setup disabled."
        );
    }
    output(
        "languages",
        &serde_json::to_string(&result.languages)?,
        None,
    )?;
    Ok(0)
}
fn codeql_summary() -> crate::error::Result<u8> {
    let repo = raw("REPO", "");
    if !regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
        .unwrap()
        .is_match(&repo)
    {
        crate::error::bail!("Invalid CodeQL repository identity");
    }
    // One bounded delayed read, not a retry of an upload or scanner mutation.
    std::thread::sleep(std::time::Duration::from_secs(5));
    let reference = raw("REF", "");
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("tool_name", "CodeQL")
        .append_pair("ref", &reference)
        .append_pair("state", "open")
        .append_pair("per_page", "100");
    let count = Github::new(&raw("GH_TOKEN", ""))?
        .request(
            "GET",
            &format!("/repos/{repo}/code-scanning/alerts?{}", query.finish()),
            None,
        )
        .ok()
        .filter(|r| r.status == 200)
        .and_then(|r| r.body.as_array().map(Vec::len));
    summary(&policy::codeql_summary(
        &repo,
        &reference,
        &raw("LANG", ""),
        &raw("ANALYSIS_OUTCOME", "unknown"),
        count,
    ))?;
    Ok(0)
}
fn artifact_tag() -> crate::error::Result<u8> {
    let result = automation_application::workflow_release::artifact_tag(
        &raw("OVERRIDE", ""),
        &raw("EVENT_NAME", ""),
        &raw("REF_TYPE", ""),
        &raw("REF_NAME", ""),
        &raw("RELEASE_TAG", ""),
    )?;
    for (key, value) in result.as_object().unwrap() {
        output(key, value.as_str().unwrap(), None)?;
    }
    Ok(0)
}
fn source_release_gate() -> crate::error::Result<u8> {
    let flag = raw("REQUIRE_SOURCE_RELEASE", "false");
    if flag == "false" {
        println!("::notice::Source-release gate explicitly disabled; Not Assessed.");
        return Ok(0);
    }
    automation_application::delivery_files::boolean(&flag)?;
    let result = automation_application::workflow_release::source_release(
        &Github::new(&raw("GH_TOKEN", ""))?,
        &raw("REPOSITORY", ""),
        &raw("SOURCE_BRANCH", ""),
        &flag,
        &raw("MAX_AGE_HOURS", "168"),
        chrono::Utc::now().timestamp(),
    )?;
    if result.is_some() {
        println!("::notice::Recent stable source release reachability verified.");
    }
    Ok(0)
}
fn promotion_extras() -> crate::error::Result<u8> {
    let values = automation_application::workflow_release::promotion_extras(
        &raw("EXTRA_SYNC_PATHS", ""),
        &raw("INCLUDE_DEPENDABOT", "true"),
        &raw("INCLUDE_METADATA", "false"),
    )?;
    output(
        "extra_allowlist_paths",
        &values.join("\n"),
        Some("__END_EXTRAS__"),
    )?;
    Ok(0)
}
fn promotion_summary() -> crate::error::Result<u8> {
    summary(
        &automation_application::workflow_release::promotion_summary(&env_values(&[
            "PROMOTED",
            "PROMOTE_OUTCOME",
            "SOURCE_BRANCH",
            "TARGET_BRANCH",
            "SOURCE_SHA",
            "TARGET_SHA",
            "TAG_NAME",
            "AUTO_RESOLVED",
            "PREVIOUS_TAG",
            "DRY_RUN",
            "REMOVED_PATHS",
            "REMOVED_VIOLATIONS",
        ])),
    )?;
    Ok(0)
}
fn hub_release_tag() -> crate::error::Result<u8> {
    let tag = raw("TAG_NAME", "");
    let source = raw("SOURCE_SHA", "");
    let dry = raw("DRY_RUN", "false");
    let tools = crate::container_git::Tools(std::env::current_dir()?);
    let plan = automation_application::workflow_release::hub_tag_plan(
        &tools,
        &tag,
        &source,
        &raw("UPDATE_MAJOR_TAG", "true"),
        &dry,
    )?;
    summary(&automation_application::workflow_release::hub_summary(
        &tag, &source, &dry,
    ))?;
    if dry == "true" {
        println!(
            "::notice::Validated exact main candidate; no branch or tag publication performed."
        );
        return Ok(0);
    }
    for args in plan {
        if !tools
            .run(&Command::Argv(args), "Hub tag-only publication")?
            .success
        {
            crate::error::bail!(
                "Hub tag-only publication failed or partially completed; inspect before retry"
            );
        }
    }
    println!("Tag-only publication acknowledged; no branch tree was pushed.");
    Ok(0)
}
fn leaf_preflight() -> crate::error::Result<u8> {
    automation_application::workflow_release::leaf_preflight(
        &raw("TAG_NAME", ""),
        &raw("PRERELEASE", ""),
        &raw("MAKE_LATEST", "true"),
    )?;
    Ok(0)
}
fn leaf_summary() -> crate::error::Result<u8> {
    summary(&automation_application::workflow_release::leaf_summary(
        &env_values(&[
            "TAG_NAME",
            "RELEASE_URL",
            "RELEASE_ID",
            "PRERELEASE",
            "RELEASE_OUTCOME",
        ]),
    ))?;
    Ok(0)
}
pub fn run(operation: &str) -> crate::error::Result<u8> {
    let working_directory = raw("BOS_WORKING_DIRECTORY", "");
    if !working_directory.is_empty() {
        let root = std::fs::canonicalize(env("GITHUB_WORKSPACE", "."))?;
        let target = std::fs::canonicalize(root.join(&working_directory))?;
        if !target.starts_with(&root) || !target.is_dir() {
            crate::error::bail!("Consumer workflow working directory escapes its checkout");
        }
        std::env::set_current_dir(target)?;
    }
    if [
        "security-settings",
        "security-findings",
        "sync-capability",
        "sync-findings",
        "node-eslint",
        "node-prettier",
        "pytest-if-present",
        "shellcheck",
        "bats",
        "pr-title-types",
        "codeql-languages",
        "artifact-release-tag",
        "promotion-extras",
        "prerelease-flag",
        "marketplace-name",
        "marketplace-guard-ref",
        "monitor-dispatch",
        "monitor-message",
        "metadata-token",
        "gate-level",
        "push-path-filter",
        "kicker-dispatch",
        "release-readiness-findings",
    ]
    .contains(&operation)
        && raw("GITHUB_OUTPUT", "").is_empty()
    {
        crate::error::bail!("GITHUB_OUTPUT is required for this workflow policy operation");
    }
    match operation {
        "security-settings" => security_settings(),
        "security-findings" => security_findings(),
        "sync-capability" => sync_capability(),
        "sync-global-config" => sync_global(),
        "sync-findings" => sync_findings(),
        "node-install" => node_install(),
        "node-eslint" => node_eslint(),
        "node-prettier" => node_prettier(),
        "python-packages" => python_packages(),
        "pytest-if-present" => pytest_optional(),
        "shell-tooling" => shell_tooling(),
        "shellcheck" => shellcheck(),
        "bats" => bats(),
        "pr-title-types" => {
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce)
                .map_err(|_| crate::error::message!("Unable to frame title-type output"))?;
            let delimiter = format!(
                "BOS_PR_TYPES_{}",
                nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            output(
                "types",
                &policy::title_types(&raw("PR_TITLE_TYPES", ""))?,
                Some(&delimiter),
            )?;
            Ok(0)
        }
        "remediation-summary" => remediation_summary(),
        "action-pytest" => action_pytest(),
        "smoke-output" => smoke_output(),
        "failure-summary" => failure_summary(),
        "playwright-browsers" => playwright_browsers(),
        "playwright-tests" => playwright_tests(),
        "codeql-languages" => codeql_languages(),
        "codeql-summary" => codeql_summary(),
        "artifact-release-tag" => artifact_tag(),
        "source-release-gate" => source_release_gate(),
        "promotion-extras" => promotion_extras(),
        "promotion-summary" => promotion_summary(),
        "hub-release-preflight" => {
            automation_application::workflow_release::hub_preflight(
                &raw("GITHUB_REF", ""),
                &raw("DEFAULT_BRANCH", ""),
            )?;
            Ok(0)
        }
        "hub-release-tag" => hub_release_tag(),
        "github-release-preflight" => leaf_preflight(),
        "prerelease-flag" => {
            output(
                "value",
                &automation_application::workflow_release::prerelease(
                    &raw("OVERRIDE", ""),
                    &raw("AUTO", ""),
                )?,
                None,
            )?;
            Ok(0)
        }
        "github-release-summary" => leaf_summary(),
        "marketplace-name"
        | "marketplace-preview-summary"
        | "marketplace-guard-ref"
        | "marketplace-guard-summary"
        | "monitor-preflight"
        | "monitor-dispatch"
        | "monitor-message"
        | "monitor-summary"
        | "metadata-token" => crate::workflow_metadata::run(operation),
        "gate-level"
        | "push-path-filter"
        | "kicker-dispatch"
        | "kicker-validate-route"
        | "kicker-route-verdict"
        | "hub-sync-propagate"
        | "gatewall-smoke"
        | "release-readiness-findings" => crate::workflow_orchestration::run(operation),
        _ => crate::error::bail!("Unknown registered native workflow operation"),
    }
}
