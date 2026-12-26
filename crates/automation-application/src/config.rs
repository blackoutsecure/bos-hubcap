//! Source: universal-config/action.yml at a954b48. This is intentionally a
//! field-specific cascade, not a deep merge or a new configuration schema.
use crate::{
    Result,
    value::{fallback, integer, text, truth},
};
use automation_domain::PolicyError;
use regex::Regex;
use serde_json::{Value, json};

fn object(value: &Value) -> Value {
    if value.is_object() {
        value.clone()
    } else {
        json!({})
    }
}
fn strings(raw: &Value, field: &str) -> Result<Vec<String>> {
    if raw.is_null() {
        return Ok(vec![]);
    }
    let values = raw
        .as_array()
        .ok_or_else(|| PolicyError(format!("{field} must be an array of strings.")))?;
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_str()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| PolicyError(format!("{field}[{i}] must be a non-empty string.")))
        })
        .collect()
}
fn scalar(repo: &Value, global: &Value, key: &str, default: Value) -> Value {
    for source in [repo, global] {
        let value = &source[key];
        if !value.is_null() && value != "" {
            return value.clone();
        }
    }
    default
}
fn list(repo: &Value, global: &Value, field: &str) -> Vec<String> {
    for source in [repo, global] {
        let values = source[field]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| text(v).trim().to_owned())
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>();
        if !values.is_empty() {
            return values;
        }
    }
    vec![]
}
fn runner(value: &Value, default: &Value, depth: usize) -> Result<Value> {
    if depth > 32 {
        return Err(PolicyError(
            "organization runner label nesting exceeds limit.".into(),
        ));
    }
    if let Some(labels) = value.as_array() {
        let labels: Vec<_> = labels
            .iter()
            .map(|v| text(v).trim().to_owned())
            .filter(|v| !v.is_empty())
            .collect();
        return Ok(if labels.is_empty() {
            default.clone()
        } else {
            json!(labels)
        });
    }
    let value = fallback(value, "").trim().to_owned();
    if value.is_empty() {
        return Ok(default.clone());
    }
    if value.starts_with('[') {
        let parsed = serde_json::from_str(&value)
            .map_err(|_| PolicyError("organization runner label is not valid JSON.".into()))?;
        return runner(&parsed, default, depth + 1);
    }
    Ok(json!(value))
}
fn fields(
    raw: &Value,
    string_defaults: &[(&str, &str)],
    true_fields: &[&str],
    false_fields: &[&str],
) -> Value {
    let mut out = json!({});
    for (field, default) in string_defaults {
        out[*field] = json!(fallback(&raw[*field], default));
    }
    for field in true_fields {
        out[*field] = json!(raw[*field] != false);
    }
    for field in false_fields {
        out[*field] = json!(raw[*field] == true);
    }
    out
}

pub struct Normalized {
    pub outputs: Vec<(String, Value)>,
    pub missing: Vec<String>,
    rows: Vec<(&'static str, String)>,
    console_rows: Vec<(&'static str, String)>,
}
impl Normalized {
    pub fn summary(&self, context: &str) -> String {
        let context = context.trim();
        let mut result = format!(
            "## Universal config snapshot{}\n\n| Field | Value |\n| --- | --- |\n",
            if context.is_empty() {
                String::new()
            } else {
                format!(" - {context}")
            }
        );
        for (field, value) in &self.rows {
            result.push_str(&format!("| {field} | {value} |\n"));
        }
        result
    }
    pub fn console(&self, context: &str) -> String {
        let mut result = format!(
            "Universal config snapshot{}:\n",
            if context.trim().is_empty() {
                String::new()
            } else {
                format!(" ({})", context.trim())
            }
        );
        for (key, value) in &self.console_rows {
            result.push_str(&format!("  {key}: {value}\n"));
        }
        result
    }
}

pub fn normalize(
    mut cfg: Value,
    global: Value,
    pyproject: Option<&str>,
    require_marketplace: bool,
) -> Result<Normalized> {
    if !cfg.is_object() {
        return Err(PolicyError(
            "Top-level config must be a JSON object.".into(),
        ));
    }
    if !global.is_object() {
        return Err(PolicyError(
            "Top-level global config must be a JSON object.".into(),
        ));
    }
    for (section, flat) in [("security", "gate"), ("sync", "managed_file_sync")] {
        if cfg[section].is_object() && cfg.get(flat).is_none() {
            cfg[flat] = cfg[section].clone();
        }
    }
    for key in [
        "upstream",
        "stages",
        "docker",
        "scout",
        "balena",
        "companion_docker",
        "release",
        "platforms",
        "security_scan",
        "repo_metadata",
        "cloudflare",
        "triggers",
    ] {
        if cfg.get(key).is_none() && cfg["launchpad"].get(key).is_some() {
            cfg[key] = cfg["launchpad"][key].clone();
        }
    }
    if let Some(general) = cfg["general"].as_object().cloned() {
        for (key, value) in general {
            if cfg.get(&key).is_none() {
                cfg[key] = value;
            }
        }
    }
    let stages = object(&cfg["stages"]);
    let cf = object(&cfg["cloudflare"]);
    // The source's summary reads these raw values with `(value or "").strip()`,
    // unlike the intentionally coercing normalized string fields. Truthy
    // non-strings therefore fail even when their stage is not enabled.
    for (field, raw) in [
        ("cloudflare.site_url", &cf["site_url"]),
        ("cloudflare.project_name", &cf["project_name"]),
        (
            "cloudflare.deployment_environment",
            &cf["deployment_environment"],
        ),
        ("upstream.source", &cfg["upstream"]["source"]),
        ("release.template_path", &cfg["release"]["template_path"]),
    ] {
        if truth(raw) && !raw.is_string() {
            return Err(PolicyError(format!(
                "{field} must be a string for configuration provenance"
            )));
        }
    }
    let sync_raw = object(&cfg["managed_file_sync"]);
    let marketplace_raw = object(&cfg["marketplace"]);
    let mut marketplace = marketplace_raw.clone();
    for key in [
        "allowlist_paths",
        "blocked_paths",
        "required_paths",
        "extra_sync_paths",
    ] {
        marketplace[key] =
            json!(strings(&marketplace_raw[key], &format!("marketplace.{key}"))?.join("\n"));
    }
    let mut metadata = object(&global["marketplace"]["repo_metadata"]);
    if let Some(repo) = marketplace_raw["repo_metadata"].as_object() {
        metadata.as_object_mut().unwrap().extend(repo.clone());
    }
    if truth(&metadata) {
        marketplace["repo_metadata"] = metadata;
    }
    let release_label = fallback(
        &marketplace_raw["release_label"],
        &fallback(&global["marketplace"]["release_label"], "auto"),
    )
    .trim()
    .to_lowercase();
    if !["auto", "none", "prerelease", "latest"].contains(&release_label.as_str()) {
        return Err(PolicyError(format!(
            "marketplace.release_label must be one of auto, none, prerelease, latest (got '{release_label}')."
        )));
    }
    marketplace["release_label"] = json!(release_label);
    if marketplace.get("source_branch").is_none() && truth(&global["marketplace"]["source_branch"])
    {
        marketplace["source_branch"] = json!(text(&global["marketplace"]["source_branch"]));
    }
    if require_marketplace && marketplace["enabled"] != true {
        return Err(PolicyError("marketplace.enabled must be true".into()));
    }
    cfg["marketplace"] = marketplace;
    cfg["security_scan"] = fields(
        &object(&cfg["security_scan"]),
        &[
            ("fail_on", "fail"),
            ("codeql_languages", ""),
            ("codeql_queries", "security-and-quality"),
            ("codeql_runs_on", ""),
        ],
        &[
            "enable",
            "blocks_release",
            "enable_kit_composite",
            "enable_posture",
            "enable_scanners",
            "enable_upload",
            "use_advanced_pat",
        ],
        &[],
    );
    let mut cloudflare = fields(
        &cf,
        &[
            ("project_name", ""),
            ("deployment_environment", ""),
            ("site_url", ""),
            ("public_dir", "."),
            ("deploy_dir", "./dist"),
            ("copy_files", ""),
            ("copy_dirs", ""),
            ("prebuild_command", ""),
            ("working_directory", ""),
            ("branch", ""),
            ("commit_message", ""),
            ("wrangler_version", ""),
            ("extra_wrangler_args", ""),
            ("deploy_artifact_name", ""),
            ("deploy", ""),
            ("runs_on", ""),
            ("security_contact", ""),
            ("generator_audit_fail_on", "never"),
            ("generator_audit_artifact_name", "site-compliance-reports"),
            ("manifest_name", ""),
            ("manifest_short_name", ""),
            ("manifest_description", ""),
            ("manifest_orientation", ""),
            ("manifest_theme_color", ""),
            ("manifest_background_color", ""),
            ("manifest_lang", ""),
            ("manifest_dir", ""),
            ("manifest_categories", ""),
            ("manifest_icons_dir", ""),
        ],
        &["clean_deploy_dir", "purge_cache"],
        &[
            "generate_sitemap",
            "generate_robots",
            "generate_security_txt",
            "generate_humans_txt",
            "generator_audit",
            "generate_manifest",
        ],
    );
    cloudflare["enabled"] = json!(stages["cloudflare_pages"] == true || truth(&cf["project_name"]));
    cloudflare["ai_bindings"] = if cf["ai_bindings"].is_array() {
        cf["ai_bindings"].clone()
    } else {
        json!([])
    };
    cloudflare["checkout_fetch_depth"] = json!(integer(&cf["checkout_fetch_depth"], 0));
    for (section, prefix) in [("redirects", "redirects"), ("headers", "headers")] {
        cloudflare[format!("generate_{prefix}")] =
            json!(cf[section]["generate"] == true || cf[format!("generate_{prefix}")] == true);
        cloudflare[format!("{prefix}_replace_existing")] = json!(
            cf[section]["replace_existing"] == true
                || cf[format!("{prefix}_replace_existing")] == true
        );
        cloudflare[format!("{prefix}_custom_rules")] = json!(fallback(
            &cf[section]["custom_rules"],
            &fallback(&cf[format!("{prefix}_custom_rules")], "")
        ));
    }
    for (key, default) in [
        ("presets", "security,cache"),
        ("csp", ""),
        ("hsts_max_age", "63072000"),
        (
            "permissions_policy",
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
        ),
        ("cache_html_control", "public, max-age=0, must-revalidate"),
        ("cache_assets_pattern", "/assets/*"),
        (
            "cache_assets_control",
            "public, max-age=31536000, immutable",
        ),
    ] {
        cloudflare[format!("headers_{key}")] = json!(fallback(
            &cf["headers"][key],
            &fallback(&cf[format!("headers_{key}")], default)
        ));
    }
    cloudflare["generate_common_content_headers"] = json!(
        cf["headers"]["generate_common_content_headers"] != false
            && cf["generate_common_content_headers"] != false
    );
    for key in [
        "common_security_txt_cache_control",
        "common_robots_txt_cache_control",
        "common_sitemap_xml_cache_control",
        "common_humans_txt_cache_control",
    ] {
        cloudflare[key] = json!(fallback(
            &cf["headers"][key],
            &fallback(&cf[key], "public, max-age=86400")
        ));
    }
    let services: Vec<_> = sync_raw["services"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect();
    let mut sync = fields(
        &sync_raw,
        &[
            ("mode", "commit"),
            ("commit_message", ""),
            (
                "fallback_commit_message",
                "chore: sync managed files from bos-automation-hub",
            ),
            ("git_user_name", "github-actions[bot]"),
            (
                "git_user_email",
                "41898282+github-actions[bot]@users.noreply.github.com",
            ),
            ("runs_on", "ubuntu-latest"),
        ],
        &["generate_commit_message"],
        &[],
    );
    sync["enabled"] = json!(!services.is_empty());
    sync["services"] = json!(services);
    sync["push_retries"] = json!(integer(&sync_raw["push_retries"], 3));
    sync["timeout_minutes"] = json!(integer(&sync_raw["timeout_minutes"], 5));
    let repo_test = object(&cfg["action_test"]);
    let global_test = object(&global["action_test"]);
    let test_scalar = |key| scalar(&repo_test, &global_test, key, Value::Null);
    let mut versions = list(&repo_test, &global_test, "python_versions");
    let mut packages = list(&repo_test, &global_test, "python_packages");
    if versions.is_empty() {
        if let Some(pyproject) = pyproject {
            let re = Regex::new(r#"requires-python\s*=\s*"[>=~!<]*\s*(\d+)\.(\d+)"#).unwrap();
            if let Some(caps) = re.captures(pyproject) {
                let floor = (
                    caps[1].parse::<i64>().unwrap_or(0),
                    caps[2].parse::<i64>().unwrap_or(0),
                );
                versions = (9..14)
                    .filter(|minor| (3, *minor) >= floor)
                    .map(|minor| format!("3.{minor}"))
                    .collect();
            }
        }
        if versions.is_empty() {
            versions.push("3.11".into());
        }
    }
    if packages.is_empty() {
        packages = if let Some(pyproject) = pyproject {
            let dev = Regex::new(r"(?s)\[project\.optional-dependencies\][^\[]*\bdev\s*=")
                .unwrap()
                .is_match(pyproject);
            vec!["-e".into(), if dev { ".[dev]".into() } else { ".".into() }]
        } else {
            vec![
                "pytest>=8.0".into(),
                "ruff>=0.6".into(),
                "PyYAML>=6.0".into(),
            ]
        };
    }
    let smoke = test_scalar("smoke_test_config");
    if !smoke.is_null() && !smoke.is_object() {
        return Err(PolicyError(
            "action_test.smoke_test_config must be an object.".into(),
        ));
    }
    let mut action_test = fields(
        &json!({
            "pytest_args": test_scalar("pytest_args"),"enable_smoke_test":test_scalar("enable_smoke_test"),
            "smoke_trigger":test_scalar("smoke_trigger"),"smoke_test_output_name":test_scalar("smoke_test_output_name"),
            "enable_ai_failure_summary":test_scalar("enable_ai_failure_summary"),
            "ai_provider":test_scalar("ai_provider"),"ai_model":test_scalar("ai_model")
        }),
        &[
            ("pytest_args", "-q"),
            ("smoke_trigger", "push-dev"),
            ("smoke_test_output_name", "version"),
            ("ai_provider", "auto"),
            ("ai_model", "auto"),
        ],
        &["enable_ai_failure_summary"],
        &["enable_smoke_test"],
    );
    action_test["python_versions"] = json!(versions);
    let os = list(&repo_test, &global_test, "os_matrix");
    action_test["os_matrix"] = if os.is_empty() {
        json!(["ubuntu-latest"])
    } else {
        json!(os)
    };
    action_test["python_packages"] = json!(packages);
    action_test["smoke_test_config"] = if smoke.is_null() { json!({}) } else { smoke };
    action_test["timeout_pytest"] = json!(integer(&test_scalar("timeout_pytest"), 10));
    action_test["timeout_smoke"] = json!(integer(&test_scalar("timeout_smoke"), 5));
    for (name, value) in [
        ("global", global.get("playwright")),
        ("repository", cfg.get("playwright")),
    ] {
        if value.is_some_and(|v| !v.is_object()) {
            return Err(PolicyError(format!(
                "{name} playwright config must be an object."
            )));
        }
    }
    let pscalar =
        |field, default| scalar(&cfg["playwright"], &global["playwright"], field, default);
    let node = text(&pscalar("node_version", json!("24")))
        .trim()
        .to_owned();
    if !Regex::new(r"^\d+(?:\.\d+){0,2}$").unwrap().is_match(&node) {
        return Err(PolicyError(
            "playwright.node_version must be a Node.js version such as '24' or '24.19.0'.".into(),
        ));
    }
    let script = text(&pscalar("test_script", json!("test:e2e")))
        .trim()
        .to_owned();
    if !Regex::new(r"^[A-Za-z0-9][A-Za-z0-9:_-]*$")
        .unwrap()
        .is_match(&script)
    {
        return Err(PolicyError(
            "playwright.test_script must be a valid npm script name.".into(),
        ));
    }
    let working = text(&pscalar("working_directory", json!(".")))
        .trim()
        .to_owned();
    if working.starts_with('/')
        || working.split('/').any(|p| p == "..")
        || !Regex::new(r"^[A-Za-z0-9._/-]+$")
            .unwrap()
            .is_match(&working)
    {
        return Err(PolicyError(
            "playwright.working_directory must be a safe repository-relative path.".into(),
        ));
    }
    let browsers = pscalar("browsers", json!(["chromium"]));
    let valid_browsers = browsers.as_array().is_some_and(|bs| {
        !bs.is_empty()
            && bs
                .iter()
                .all(|b| ["chromium", "firefox", "webkit"].iter().any(|a| b == a))
            && bs.iter().enumerate().all(|(i, b)| !bs[..i].contains(b))
    });
    if !valid_browsers {
        return Err(PolicyError("playwright.browsers must be a non-empty array of unique chromium, firefox, and/or webkit values.".into()));
    }
    let pint = |key, default, maximum| -> Result<i64> {
        let v = pscalar(key, json!(default));
        let parsed = v.as_i64().or_else(|| {
            v.as_str()
                .filter(|s| s.trim().chars().all(|c| c.is_ascii_digit()))
                .and_then(|s| s.trim().parse().ok())
        });
        parsed.filter(|v| (1..=maximum).contains(v)).ok_or_else(|| {
            PolicyError(format!(
                "playwright.{key} must be an integer between 1 and {maximum}."
            ))
        })
    };
    let playwright = json!({"node_version":node,"test_script":script,"working_directory":working,"browsers":browsers,
        "timeout_minutes":pint("timeout_minutes",20,120)?,"artifact_retention_days":pint("artifact_retention_days",14,90)?});
    let mut rv_raw = object(&global["release_validation"]);
    rv_raw.as_object_mut().unwrap().extend(
        object(&cfg["release_validation"])
            .as_object()
            .unwrap()
            .clone(),
    );
    let enforce = fallback(&rv_raw["enforce"], "fail").to_lowercase();
    if !["fail", "warn", "never"].contains(&enforce.as_str()) {
        return Err(PolicyError(
            "release_validation.enforce must be `fail`, `warn`, or `never`.".into(),
        ));
    }
    let version = fallback(&rv_raw["version_match"], "warn").to_lowercase();
    if !["fail", "warn", "skip"].contains(&version.as_str()) {
        return Err(PolicyError(
            "release_validation.version_match must be `fail`, `warn`, or `skip`.".into(),
        ));
    }
    let mut release_validation = fields(
        &rv_raw,
        &[("custom_hook", ".github/scripts/release-validation.sh")],
        &[
            "enabled",
            "run_node",
            "run_python",
            "run_custom",
            "verify_clean_tree",
            "require_lockfile",
        ],
        &[],
    );
    release_validation["enforce"] = json!(enforce);
    release_validation["version_match"] = json!(version);
    release_validation["required_paths"] = json!(strings(
        rv_raw
            .get("required_paths")
            .unwrap_or(&json!(["README.md", "LICENSE"])),
        "release_validation.required_paths"
    )?);
    release_validation["custom_commands"] = json!(strings(
        &rv_raw["custom_commands"],
        "release_validation.custom_commands"
    )?);
    if rv_raw.get("run_rust").is_some() {
        release_validation["run_rust"] = json!(rv_raw["run_rust"] != false);
    }
    let org_raw = object(&cfg["organization"]);
    let default = runner(&org_raw["runners"]["default"], &json!("ubuntu-latest"), 0)?;
    let runners = json!({"default":default,"x64":runner(&org_raw["runners"]["x64"],&default,0)?,"arm64":runner(&org_raw["runners"]["arm64"],&default,0)?});
    let mut reporting = fields(
        &org_raw["reporting"],
        &[
            ("html_path", "blackout-secure-report.html"),
            ("pdf_path", "blackout-secure-report.pdf"),
            ("artifact_name", "blackout-secure-audit-report"),
            ("title_prefix", "Blackout Secure"),
        ],
        &["enable_job_summary", "enable_annotations", "enable_html"],
        &["enable_pdf"],
    );
    let fail_on = fallback(&org_raw["reporting"]["fail_on"], "fail")
        .trim()
        .to_lowercase();
    if !["fail", "warn", "never"].contains(&fail_on.as_str()) {
        return Err(PolicyError(
            "organization.reporting.fail_on must be `fail`, `warn`, or `never`.".into(),
        ));
    }
    reporting["fail_on"] = json!(fail_on);
    let timeout = integer(&org_raw["defaults"]["timeout_minutes"], 30);
    let mut workflows = json!({});
    for key in [
        "security",
        "sync",
        "launchpad",
        "marketplace",
        "action_test",
        "release",
    ] {
        let raw = &org_raw["workflows"][key];
        workflows[key] = json!({"runs_on":runner(&raw["runs_on"],&default,0)?,"timeout_minutes":integer(&raw["timeout_minutes"],timeout)});
    }
    let organization = json!({"runners":runners,"reporting":reporting,"defaults":{"timeout_minutes":timeout},"workflows":workflows});
    let enabled = [
        ("docker", stages["docker"] == true),
        ("balena", stages["balena"] == true),
        ("github_release", stages["github_release"] == true),
        ("cloudflare_pages", cloudflare["enabled"] == true),
        ("managed_files_sync", !services.is_empty()),
    ];
    let enabled_names = enabled
        .iter()
        .filter(|(_, v)| *v)
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(", ");
    let enabled_names = if enabled_names.is_empty() {
        "(none)".to_owned()
    } else {
        enabled_names
    };
    let mut result = Normalized {
        outputs: vec![],
        missing: vec![],
        rows: vec![("Enabled stages", format!("✅ `{enabled_names}`"))],
        console_rows: vec![("enabled_stages", enabled_names)],
    };
    for (field, key, value, required, show) in [
        (
            "Upstream source",
            "upstream_source",
            fallback(&cfg["upstream"]["source"], "").trim().to_owned(),
            true,
            enabled[0].1 || enabled[1].1,
        ),
        (
            "Cloudflare project",
            "cloudflare_project",
            fallback(&cf["project_name"], "").trim().to_owned(),
            true,
            enabled[3].1,
        ),
        (
            "Cloudflare environment",
            "cloudflare_environment",
            fallback(&cf["deployment_environment"], "")
                .trim()
                .to_owned(),
            false,
            enabled[3].1,
        ),
        (
            "Cloudflare site URL",
            "cloudflare_site_url",
            fallback(&cf["site_url"], "").trim().to_owned(),
            false,
            enabled[3].1,
        ),
    ] {
        if show {
            result.console_rows.push((
                key,
                if value.is_empty() {
                    "(unset)".into()
                } else {
                    value.clone()
                },
            ));
            if !value.is_empty() {
                result.rows.push((field, format!("✅ `{value}`")));
            } else if required {
                result.rows.push((field, "❌ **unset (required)**".into()));
                result.missing.push(
                    if key == "upstream_source" {
                        "upstream.source"
                    } else {
                        "cloudflare.project_name"
                    }
                    .into(),
                );
            }
        }
    }
    if enabled[4].1 {
        let mode = sync_raw["mode"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("commit")
            .to_owned();
        result.rows.extend([
            ("Sync mode", format!("✅ `{mode}`")),
            ("Sync services", format!("✅ `{}`", services.join(", "))),
        ]);
        result
            .console_rows
            .extend([("sync_mode", mode), ("sync_services", services.join(", "))]);
    }
    if enabled[2].1 && truth(&cfg["release"]["template_path"]) {
        result.rows.push((
            "Release template path",
            format!("✅ `{}`", text(&cfg["release"]["template_path"])),
        ));
    }
    let label = |v: &Value| {
        if let Some(a) = v.as_array() {
            a.iter().map(text).collect::<Vec<_>>().join(", ")
        } else {
            text(v)
        }
    };
    result.rows.extend([
        ("Default runner", format!("✅ `{}`", label(&default))),
        (
            "Runner (x64 / arm64)",
            format!(
                "✅ `{}` / `{}`",
                label(&runners["x64"]),
                label(&runners["arm64"])
            ),
        ),
        ("Default job timeout", format!("✅ `{timeout}` min")),
        (
            "Report policy",
            format!(
                "✅ `fail_on={fail_on}`, summary={}, annotations={}",
                reporting["enable_job_summary"], reporting["enable_annotations"]
            ),
        ),
    ]);
    result.console_rows.extend([
        ("default_runner", label(&default)),
        ("default_timeout_minutes", timeout.to_string()),
        ("reporting_fail_on", fail_on),
    ]);
    result.outputs = [
        ("cfg", cfg),
        ("cloudflare", cloudflare),
        ("sync", sync),
        ("action_test", action_test),
        ("playwright", playwright),
        ("release_validation", release_validation),
        ("organization", organization),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v))
    .collect();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bool_is_not_integer_and_list_precedence_differs() {
        let v = normalize(
            json!({"action_test":{"python_versions":[],"timeout_pytest":true}}),
            json!({"action_test":{"python_versions":["3.13"]}}),
            None,
            false,
        )
        .unwrap();
        let outputs: std::collections::HashMap<_, _> = v.outputs.into_iter().collect();
        assert_eq!(outputs["action_test"]["python_versions"], json!(["3.13"]));
        assert_eq!(outputs["action_test"]["timeout_pytest"], 10);
        assert!(
            normalize(
                json!({"playwright":{"browsers":[]}}),
                json!({}),
                None,
                false
            )
            .is_err()
        );
        assert!(
            normalize(
                json!({"playwright":{"timeout_minutes":true}}),
                json!({}),
                None,
                false
            )
            .is_err()
        );
    }
    #[test]
    fn flat_null_wins_over_hoisting_and_unknown_external_blocks_survive() {
        let v = normalize(
            json!({"gate":null,"security":{"enable":true},"code_scanning":{"custom":0}}),
            json!({}),
            None,
            false,
        )
        .unwrap();
        assert!(v.outputs[0].1["gate"].is_null());
        assert_eq!(v.outputs[0].1["code_scanning"]["custom"], 0);
    }
    #[test]
    fn applicable_missing_policy_has_summary_but_no_success() {
        let v = normalize(json!({"stages":{"docker":true}}), json!({}), None, false).unwrap();
        assert_eq!(v.missing, ["upstream.source"]);
        assert!(v.summary("test").contains("unset (required)"));
    }
}
