use crate::{
    JsonHttp, Result,
    value::{text, truth},
};
use automation_domain::PolicyError;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn value(input: &Value, key: &str, default: &str) -> String {
    input
        .get(key)
        .filter(|v| truth(v))
        .map_or_else(|| default.into(), text)
}
fn object(value: &Value) -> Result<serde_json::Map<String, Value>> {
    if !truth(value) {
        return Ok(serde_json::Map::new());
    }
    value
        .as_object()
        .cloned()
        .ok_or_else(|| error("Workflow policy object is malformed"))
}
pub fn ignored(name: &str) -> bool {
    [
        ".git",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "out",
        ".venv",
        "venv",
        "env",
        ".tox",
        "__pycache__",
    ]
    .contains(&name)
}
pub fn security_settings(config: &Value, input: &Value, files: &[String]) -> Result<Value> {
    if !config.is_object() {
        return Err(error("Universal security configuration must be an object"));
    }
    let configured = match config.get("gate") {
        None => serde_json::Map::new(),
        Some(v) => v
            .as_object()
            .cloned()
            .ok_or_else(|| error("security config must be an object"))?,
    };
    let mut gate = json!({"enable_lint":true,"node_lint_mode":"auto","node_version":"20","python_lint_mode":"auto","python_version":"3.11","python_packages":["ruff>=0.6","pytest>=8.0","PyYAML>=6.0"],"shell_lint_mode":"auto","enable_dependency_review":true,"enable_code_scan":true,"enable_pinned_actions_check":true,"enable_pr_title_check":true,"pr_title_types":"feat,fix,docs,style,refactor,perf,test,build,ci,chore,revert","enable_readme_header_check":true,"readme_header_profile":"auto","code_scan_fail_on":"fail","code_scan_http_timeout":"20"});
    gate.as_object_mut().unwrap().extend(configured.clone());
    let use_config = value(input, "EVENT_NAME", "") != "workflow_call"
        || value(input, "CONFIG_AUTHORITATIVE", "").to_lowercase() == "true";
    if !use_config {
        for (key, env, default) in [
            ("enable_lint", "INPUT_ENABLE_LINT", true),
            ("enable_node_lint", "INPUT_ENABLE_NODE_LINT", false),
            ("enable_python_lint", "INPUT_ENABLE_PYTHON_LINT", false),
            ("enable_shell_lint", "INPUT_ENABLE_SHELL_LINT", false),
            (
                "enable_dependency_review",
                "INPUT_ENABLE_DEPENDENCY_REVIEW",
                true,
            ),
            ("enable_code_scan", "INPUT_ENABLE_CODE_SCAN", true),
            (
                "enable_pinned_actions_check",
                "INPUT_ENABLE_PINNED_ACTIONS",
                true,
            ),
            ("enable_pr_title_check", "INPUT_ENABLE_PR_TITLE", true),
            ("enable_readme_header_check", "INPUT_ENABLE_README", true),
        ] {
            let raw = value(input, env, "").to_lowercase();
            gate[key] = json!(if raw.is_empty() {
                default
            } else {
                raw == "true"
            });
        }
        for (key, env, default) in [
            ("node_version", "INPUT_NODE_VERSION", "20"),
            ("python_version", "INPUT_PYTHON_VERSION", "3.11"),
            ("readme_header_profile", "INPUT_README_PROFILE", "auto"),
            ("code_scan_fail_on", "INPUT_CODE_SCAN_FAIL_ON", "fail"),
            (
                "code_scan_http_timeout",
                "INPUT_CODE_SCAN_HTTP_TIMEOUT",
                "20",
            ),
        ] {
            gate[key] = json!(value(input, env, default));
        }
        gate["pr_title_types"] = json!(value(
            input,
            "INPUT_PR_TITLE_TYPES",
            &text(&gate["pr_title_types"])
        ));
    }
    let mut signals: BTreeMap<&str, BTreeSet<String>> = ["node", "python", "shell"]
        .into_iter()
        .map(|s| (s, BTreeSet::new()))
        .collect();
    for path in files {
        if path.split('/').any(ignored) {
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        let extension = name
            .rsplit_once('.')
            .map(|(_, e)| format!(".{}", e.to_lowercase()))
            .unwrap_or_default();
        let node_marker = [
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        ]
        .contains(&name);
        let python_marker = [
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "requirements.txt",
            "Pipfile",
            "poetry.lock",
        ]
        .contains(&name);
        if node_marker
            || [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"].contains(&extension.as_str())
        {
            signals.get_mut("node").unwrap().insert(if node_marker {
                name.into()
            } else {
                extension.clone()
            });
        }
        if python_marker
            || extension == ".py"
            || (name.starts_with("requirements-") && extension == ".txt")
        {
            signals.get_mut("python").unwrap().insert(if python_marker {
                name.into()
            } else {
                extension.clone()
            });
        }
        if [".sh", ".bash", ".bats"].contains(&extension.as_str()) {
            signals.get_mut("shell").unwrap().insert(extension);
        }
    }
    let mut quality = serde_json::Map::new();
    for name in ["node", "python", "shell"] {
        let key = format!("{name}_lint_mode");
        let mode = if let Some(mode) = configured.get(&key) {
            mode.clone()
        } else if !use_config {
            json!(value(
                input,
                &format!("INPUT_ENABLE_{}_LINT", name.to_uppercase()),
                "auto"
            ))
        } else {
            gate[&key].clone()
        };
        let mode = match mode {
            Value::Bool(b) => if b { "true" } else { "false" }.to_owned(),
            Value::String(s) if ["auto", "true", "false"].contains(&s.as_str()) => s,
            _ => return Err(error("Language lint mode must be auto, true, or false")),
        };
        let signals = signals
            .remove(name)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        let title = match name {
            "node" => "Node",
            "python" => "Python",
            _ => "Shell",
        };
        let (status, reason) = if mode == "true" {
            ("applicable", "Explicitly enabled by policy.".into())
        } else if mode == "false" {
            ("disabled", "Explicitly disabled by policy.".into())
        } else if !signals.is_empty() {
            (
                "applicable",
                format!("{title} signals detected: {}.", signals.join(", ")),
            )
        } else {
            (
                "not_applicable",
                format!("No {title} source or package metadata detected."),
            )
        };
        quality.insert(
            name.into(),
            json!({"mode":mode,"status":status,"signals":signals,"reason":reason}),
        );
        gate[format!("enable_{name}_lint")] = json!(status == "applicable");
    }
    gate["quality_applicability"] = quality.into();
    Ok(gate)
}
pub fn reporting(reporting: &Value) -> Result<Value> {
    let reporting = object(reporting)?;
    let mut result = serde_json::Map::new();
    for (key, source, default, lower) in [
        ("fail_on", "fail_on", "fail", false),
        ("enable_summary", "enable_job_summary", "true", true),
        ("enable_annotations", "enable_annotations", "true", true),
        ("title_prefix", "title_prefix", "Blackout Secure", false),
        ("enable_html", "enable_html", "true", true),
        ("enable_pdf", "enable_pdf", "false", true),
        (
            "html_path",
            "html_path",
            "blackout-secure-report.html",
            false,
        ),
        ("pdf_path", "pdf_path", "blackout-secure-report.pdf", false),
        (
            "artifact_name",
            "artifact_name",
            "blackout-secure-audit-report",
            false,
        ),
    ] {
        let value = reporting.get(source).map_or_else(|| default.into(), text);
        result.insert(
            key.into(),
            json!(if lower { value.to_lowercase() } else { value }),
        );
    }
    Ok(result.into())
}
pub fn security_findings(
    input: &Value,
    org: &Value,
    gate: &Value,
    config: &Value,
) -> Result<Value> {
    let gates = [
        (
            "SG001",
            "R_CONFIG",
            "Universal config",
            "quality",
            "Fix `.github/bos-universal-config.json` so every downstream gate can resolve its policy.",
        ),
        (
            "SG010",
            "R_LINT",
            "Workflow / Markdown / YAML lint",
            "quality",
            "Run the kit lint composite locally and correct the reported files.",
        ),
        (
            "SG011",
            "R_NODE",
            "Node (ESLint + Prettier)",
            "quality",
            "Run `npm run lint` and `npx prettier --check` locally, then commit the fixes.",
        ),
        (
            "SG012",
            "R_PYTHON",
            "Python (Ruff + pytest)",
            "quality",
            "Run `ruff check .` and `pytest -q` locally, then commit the fixes.",
        ),
        (
            "SG013",
            "R_SHELL",
            "Shell (ShellCheck + Bats)",
            "quality",
            "Run ShellCheck and Bats locally and correct the reported scripts.",
        ),
        (
            "SG020",
            "R_DEPREVIEW",
            "Dependency review",
            "security",
            "Remove or upgrade the flagged dependency, or correct its license.",
        ),
        (
            "SG021",
            "R_CODESCAN",
            "Code scanning + posture audit",
            "security",
            "Review the SARIF findings on the Security tab and remediate the reported rules.",
        ),
        (
            "SG022",
            "R_PINNED",
            "Pinned third-party actions",
            "security",
            "Pin every third-party `uses:` reference to a 40-char commit SHA.",
        ),
        (
            "SG030",
            "R_README",
            "Canonical README header",
            "compliance",
            "Restore the canonical Blackout Secure README header for this repo profile.",
        ),
        (
            "SG031",
            "R_PRTITLE",
            "Conventional PR title",
            "compliance",
            "Retitle the PR as `<type>: <subject>` using an allowed conventional-commit type.",
        ),
    ];
    let mut findings = Vec::new();
    for (id, key, control, group, remediation) in gates {
        let result = value(input, key, "skipped");
        let quality_name = match id {
            "SG011" => "node",
            "SG012" => "python",
            "SG013" => "shell",
            _ => "",
        };
        let quality = &gate["quality_applicability"][quality_name];
        let mut severity = match result.as_str() {
            "success" => "pass",
            "skipped" => "skip",
            _ => "fail",
        };
        let mut evidence = format!("job result: {result}");
        let mut advice = if severity == "pass" {
            "—".to_owned()
        } else if severity == "skip" {
            "Enable this gate in `.github/bos-universal-config.json` to obtain a verdict.".into()
        } else {
            remediation.into()
        };
        if result == "skipped"
            && ["disabled", "not_applicable"]
                .iter()
                .any(|s| quality["status"] == *s)
        {
            severity = quality["status"].as_str().unwrap();
            let reason = value(quality, "reason", "No applicability details were reported.");
            evidence = format!("job result: skipped; {reason}");
            advice = reason;
        } else if result == "success"
            && !quality_name.is_empty()
            && value(input, &format!("A_{}", quality_name.to_uppercase()), "") == "false"
        {
            severity = "skip";
            evidence =
                "job result: success; one or more requested tool stages were Not Assessed".into();
            advice = "Provide the missing consumer scripts/tests to obtain complete tool coverage."
                .into();
        }
        findings.push(json!({"id":id,"severity":severity,"control":control,"evidence":evidence,"remediation":advice,"group":group}));
    }
    let reporting_cfg = &org["reporting"];
    let mut result = reporting(reporting_cfg)?;
    let organization = &config["organization"];
    let wf = &organization["workflows"]["security"];
    let mut context = Vec::new();
    let runs_on = if truth(&org["workflows"]["security"]["runs_on"]) {
        org["workflows"]["security"]["runs_on"].clone()
    } else {
        json!("ubuntu-latest")
    };
    let timeout = if truth(&org["workflows"]["security"]["timeout_minutes"]) {
        org["workflows"]["security"]["timeout_minutes"].clone()
    } else {
        json!(30)
    };
    if !organization["runners"]["default"].is_null() {
        context.push(json!({"label":"Runner","value":runs_on,"meaning":"Explicitly configured by `organization.runners.default`."}));
    }
    if !wf["timeout_minutes"].is_null() {
        context.push(json!({"label":"Job timeout","value":format!("{} min",text(&timeout)),"meaning":"Explicitly configured by `organization.workflows.security.timeout_minutes`."}));
    }
    let gate_cfg = if truth(&config["gate"]) {
        &config["gate"]
    } else {
        &config["security"]
    };
    if gate_cfg.get("code_scan_fail_on").is_some() {
        context.push(json!({"label":"Code-scan fail policy","value":gate["code_scan_fail_on"],"meaning":"Forwarded to bos-code-scanning-kit's `fail_on` input."}));
    }
    if organization["reporting"].get("fail_on").is_some() {
        context.push(json!({"label":"Report fail policy","value":reporting_cfg["fail_on"],"meaning":"Severity tier that makes this required check exit non-zero."}));
    }
    result["findings"] = json!(findings);
    result["context_rows"] = json!(context);
    Ok(result)
}
pub fn sync_findings(input: &Value, config: &Value, reporting_cfg: &Value) -> Result<Value> {
    let mode = value(input, "MODE", "commit");
    if !["commit", "check"].contains(&mode.as_str()) {
        return Err(error("Managed sync mode must be commit or check"));
    }
    let status = value(input, "SYNC_RESULT", "skipped");
    let changed = value(input, "CHANGED", "").to_lowercase() == "true";
    let has_token = value(input, "HAS_SYNC_TOKEN", "false").to_lowercase() == "true";
    let files = value(input, "CHANGED_FILES", "")
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let sha = value(input, "COMMIT_SHA", "").trim().to_owned();
    let success = status == "success";
    let applied = success && changed && !sha.is_empty();
    let mut rows = vec![
        json!({"id":"MS001","severity":if success{"pass"}else{"fail"},"group":"sync","control":"Managed-file reconciliation","evidence":if success{format!("engine completed in `{mode}` mode")}else{format!("engine result: {status}")},"remediation":if success{"No action needed."}else{"Read the managed-file-sync error above. Config errors exit 2 and usually mean an unknown service or an unreachable config tier."}}),
    ];
    let (severity, control, evidence, advice) = if mode == "check" {
        (
            if !success || changed { "fail" } else { "pass" },
            "Managed-file drift gate",
            if changed {
                format!("{} file(s) out of sync", files.len())
            } else if success {
                "working tree matches the managed catalog".into()
            } else {
                "managed-file drift is Not Assessed".into()
            },
            if changed {
                "Re-run this workflow in `commit` mode, or apply the diff above locally."
            } else if success {
                "No action needed."
            } else {
                "Fix the failed sync assessment before claiming no drift."
            },
        )
    } else if applied {
        (
            "pass",
            "Managed-file drift applied",
            format!(
                "{} file(s) updated in commit `{}`",
                files.len(),
                sha.chars().take(7).collect::<String>()
            ),
            "Applied automatically by the managed sync commit — no action needed.",
        )
    } else if success && !changed {
        (
            "pass",
            "Managed-file drift applied",
            "no drift detected".into(),
            "No action needed — working tree already matched the managed catalog.",
        )
    } else {
        (
            "fail",
            "Managed-file drift applied",
            format!(
                "{} file(s) changed; commit/push not acknowledged",
                files.len()
            ),
            "Review the failed or missing commit; inspect before retry. No applied claim is made.",
        )
    };
    rows.push(json!({"id":"MS010","severity":severity,"group":"sync","control":control,"evidence":evidence,"remediation":advice}));
    rows.push(json!({"id":"MS020","severity":if !has_token{"skip"}else if success{"pass"}else{"warn"},"group":"credentials","control":"Workflow-file sync capability","evidence":if has_token&&success{"workflow-sync App token or legacy PAT available; workflow services completed successfully"}else if has_token{"workflow-sync credential available, but sync did not complete; workflow-file state is unverified"}else{"workflow-sync credential absent; managed kicker workflows were skipped"},"remediation":if has_token&&success{"—"}else if has_token{"Review and fix the sync-engine failure, then rerun in `commit` mode to verify managed workflow files."}else{"Configure the Gatewall GitHub App profile with `Workflows: write`. GITHUB_TOKEN can never write to `.github/workflows/**`."}}));
    for path in files.iter().take(50) {
        rows.push(json!({"id":"MS030","severity":if mode=="check"{"warn"}else if applied{"pass"}else{"skip"},"group":"files","control":"Managed file","evidence":format!("`{path}`"),"remediation":if mode=="check"{"Drift detected; rerun in `commit` mode to apply this file."}else if applied{"Applied by the managed sync commit."}else{"File publication is Not Assessed; no commit/push acknowledgment."}}));
    }
    let mut context = vec![
        json!({"label":"Sync engine","value":"Blackout Secure Managed File Sync","meaning":"Upstream package responsible for reconciliation and its native job summary."}),
        json!({"label":"Sync engine ref","value":"c176d7c1def5f5b72cd3d45b8c5bd73c157187ef","meaning":"Pinned action ref; source: https://github.com/blackoutsecure/bos-managed-file-sync-action."}),
        json!({"label":"Mode","value":mode,"meaning":"`commit` writes and pushes; `check` is a read-only drift gate."}),
        json!({"label":"Changed files","value":files.len(),"meaning":"Managed files the engine created, updated, or removed."}),
    ];
    if !config["organization"]["workflows"]["sync"]["runs_on"].is_null() {
        let runner: Value = serde_json::from_str(&value(input, "RUNS_ON", "null"))
            .map_err(|_| error("Invalid resolved sync runner"))?;
        context.push(json!({"label":"Runner","value":runner,"meaning":"Explicitly configured by `organization.workflows.sync.runs_on`."}));
    }
    if !sha.is_empty() {
        context.push(json!({"label":"Commit","value":sha,"meaning":"Commit created by this run, when drift was applied."}));
    }
    let mut result = reporting(reporting_cfg)?;
    result["findings"] = json!(rows);
    result["context_rows"] = json!(context);
    Ok(result)
}
pub fn packages(config: &Value) -> Result<Vec<String>> {
    let list = config["python_packages"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| error("Python packages must be a nonempty array"))?;
    list.iter()
        .map(|v| {
            v.as_str()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| error("Python packages must contain nonempty strings"))
        })
        .collect()
}
pub fn browsers(config: &Value) -> Result<Vec<String>> {
    config
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| error("Playwright browsers must be a nonempty array"))?
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|v| ["chromium", "firefox", "webkit"].contains(v))
                .map(str::to_owned)
                .ok_or_else(|| error("Unknown Playwright browser"))
        })
        .collect()
}
pub fn title_types(input: &str) -> Result<String> {
    let list = input.split(',').map(str::trim).collect::<Vec<_>>();
    if list
        .iter()
        .any(|s| s.is_empty() || s.contains(['\n', '\r']))
    {
        return Err(error(
            "PR title types must contain nonempty single-line comma-separated types",
        ));
    }
    Ok(list.join("\n"))
}
pub fn words(input: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escape = false;
    let mut active = false;
    for c in input.chars() {
        if escape {
            word.push(c);
            escape = false;
            active = true;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escape = true;
            active = true;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                word.push(c);
            }
            active = true;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            active = true;
        } else if c.is_whitespace() {
            if active {
                result.push(std::mem::take(&mut word));
                active = false;
            }
        } else if ";|&<>$`".contains(c) {
            return Err(error(
                "Consumer test arguments are literal argv, not shell programs",
            ));
        } else {
            word.push(c);
            active = true;
        }
    }
    if escape || quote.is_some() {
        return Err(error("Unterminated quoted consumer test argument"));
    }
    if active {
        result.push(word);
    }
    Ok(result)
}
pub struct Languages {
    pub languages: Vec<String>,
    pub default_owned: bool,
    pub warning: bool,
    pub default_languages: String,
}
pub fn codeql_languages(
    http: &impl JsonHttp,
    repo: &str,
    input: &str,
    workflows: bool,
) -> Result<Languages> {
    if !regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
        .unwrap()
        .is_match(repo)
    {
        return Err(error("Invalid CodeQL repository identity"));
    }
    let setup = http.request(
        "GET",
        &format!("/repos/{repo}/code-scanning/default-setup"),
        None,
    );
    let state = setup
        .as_ref()
        .ok()
        .filter(|r| r.status == 200)
        .and_then(|r| r.body["state"].as_str())
        .unwrap_or("");
    if state == "configured" {
        return Ok(Languages {
            languages: Vec::new(),
            default_owned: true,
            warning: false,
            default_languages: setup.unwrap().body["languages"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_else(|| "?".into()),
        });
    }
    let warning = state.is_empty();
    let supported = [
        "python",
        "javascript-typescript",
        "go",
        "java-kotlin",
        "c-cpp",
        "csharp",
        "ruby",
        "swift",
        "actions",
    ];
    let languages = if input != "auto" {
        let list: Value = serde_json::from_str(input)
            .map_err(|_| error("CodeQL languages must be a JSON string array or exact auto"))?;
        list.as_array()
            .ok_or_else(|| error("CodeQL languages must be an array"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|v| supported.contains(v))
                    .map(str::to_owned)
                    .ok_or_else(|| error("Unknown CodeQL language identifier"))
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        let response = http.request("GET", &format!("/repos/{repo}/languages"), None)?;
        if response.status != 200 {
            return Err(error(
                "Linguist language discovery Not Assessed; refusing to label unknown source unsupported",
            ));
        }
        let object = response
            .body
            .as_object()
            .ok_or_else(|| error("Malformed linguist language inventory"))?;
        let mut keys = object.keys().collect::<Vec<_>>();
        keys.sort();
        let mut list = Vec::new();
        for language in keys {
            let mapped = match language.as_str() {
                "Python" => "python",
                "JavaScript" | "TypeScript" => "javascript-typescript",
                "Go" => "go",
                "Java" | "Kotlin" => "java-kotlin",
                "C" | "C++" => "c-cpp",
                "C#" => "csharp",
                "Ruby" => "ruby",
                "Swift" => "swift",
                _ => continue,
            };
            if !list.iter().any(|v| v == mapped) {
                list.push(mapped.to_owned());
            }
        }
        if workflows {
            list.push("actions".into());
        }
        list
    };
    Ok(Languages {
        languages,
        default_owned: false,
        warning,
        default_languages: String::new(),
    })
}
pub fn codeql_summary(
    repo: &str,
    reference: &str,
    language: &str,
    outcome: &str,
    count: Option<usize>,
) -> String {
    let url = format!(
        "https://github.com/{repo}/security/code-scanning?query=tool%3ACodeQL+ref%3A{}",
        reference.replace('/', "%2F")
    );
    let mut output = format!(
        "## CodeQL · `{}` · ref `{}`\n\n",
        crate::report::cell(language),
        crate::report::cell(reference)
    );
    if outcome != "success" {
        output.push_str("Analysis did not complete successfully — **Not Assessed**. Historical alert counts do not prove this run scanned successfully.\n");
    }
    match count{Some(0)if outcome=="success"=>output.push_str(&format!("**0 open CodeQL alerts** on `{}`. Scan completed, nothing to fix.\n",crate::report::cell(reference))),Some(n)=>output.push_str(&format!("**{n} open CodeQL alert(s)**. [View in Security tab]({url}).\n")),None=>output.push_str(&format!("Alert metadata **Not Assessed** — API unavailable, indexing incomplete or permission missing. Check the [Security tab]({url}) directly.\n"))}
    output
}
pub fn failure_summary(
    http: &impl JsonHttp,
    cells: &[(String, String)],
    enabled: bool,
    model: &str,
) -> Result<String> {
    let mut result = "## Action test failure summary\n\n".to_owned();
    if cells.is_empty() {
        result.push_str("pytest matrix failed, but no per-cell failure log was captured.\n");
        return Ok(result);
    }
    result.push_str("Failed matrix cells:\n\n");
    for (cell, _) in cells {
        result.push_str(&format!("- `{}`\n", crate::report::cell(cell)));
    }
    if !enabled {
        return Ok(result);
    }
    let mut prompt="The following GitHub Actions pytest matrix cells failed. For each, the tail of its captured output follows. In 2-3 sentences, give a root-cause hypothesis a maintainer can start triaging from. Output plain text only, no markdown headers.\n\n".to_owned();
    for (cell, log) in cells {
        prompt.push_str(&format!(
            "### {cell}\n{}\n\n",
            crate::report::redact(log, "***")
        ));
    }
    let response=http.request("POST","/inference/chat/completions",Some(&json!({"model":model,"temperature":0.1,"messages":[{"role":"system","content":"You are a precise CI triage assistant. Output plain text only."},{"role":"user","content":prompt}]})));
    if let Ok(response) = response
        && response.status == 200
        && let Some(content) = response.body["choices"][0]["message"]["content"]
            .as_str()
            .filter(|s| !s.is_empty())
    {
        result.push_str(&format!(
            "\n**AI hypothesis** ({}):\n\n{}\n",
            crate::report::cell(model),
            crate::report::esc(&crate::report::redact(content, "***"))
        ));
    }
    Ok(result)
}
