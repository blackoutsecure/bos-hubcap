use crate::{JsonHttp, Result, admission, delivery_files, provider_release, release_metadata};
use automation_domain::PolicyError;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn deny(message: &str) -> PolicyError {
    PolicyError(message.into())
}

pub fn field<'a>(input: &'a Value, key: &str) -> Result<&'a str> {
    match input.get(key) {
        None => Ok(""),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(deny(
            "Workflow fields must retain their declared string shape",
        )),
    }
}

fn flag(input: &Value, key: &str) -> Result<bool> {
    let value = field(input, key)?;
    if value.is_empty() {
        Ok(false)
    } else {
        delivery_files::boolean(value)
    }
}

fn no_whitespace(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(|c| c.is_ascii_whitespace() || c == '\0')
}

fn strip_space(value: &str) -> String {
    value.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

pub fn docker_namespace(input: &str, secret: &str) -> Result<(String, bool)> {
    let selected = if input.is_empty() { secret } else { input };
    let namespace = strip_space(selected);
    if !crate::workflow_platform::block_slug(&namespace) {
        return Err(deny(
            "A valid Docker Hub namespace is required; whitespace does not select a fallback",
        ));
    }
    Ok((namespace, input.is_empty() && !secret.is_empty()))
}

pub fn docker_image(registry: &str, namespace: &str, image: &str) -> Result<String> {
    let registry = strip_space(registry);
    let image = strip_space(image);
    if registry.is_empty()
        || !crate::workflow_platform::block_slug(namespace)
        || !crate::workflow_platform::block_slug(&image)
        || registry.contains(['\n', '\r', '\0'])
    {
        return Err(deny("Docker image reference components are invalid"));
    }
    Ok(format!("{registry}/{namespace}/{image}"))
}

pub fn docker_preflight(input: &Value, username: &str, token: &str) -> Result<()> {
    for value in [
        field(input, "IMAGE_NAME")?,
        field(input, "REGISTRY")?,
        username,
        token,
    ] {
        if !no_whitespace(value) {
            return Err(deny(
                "Required Docker input or credential is empty or contains whitespace",
            ));
        }
    }
    if !crate::workflow_platform::block_slug(field(input, "IMAGE_NAME")?)
        || !["auto", "dockerfile", "file", "git_tag", "sha"]
            .contains(&field(input, "VERSION_SOURCE")?)
    {
        return Err(deny("Docker image name or version_source is invalid"));
    }
    for key in ["IMAGE_VERSION", "DISTRO"] {
        let value = field(input, key)?;
        if !value.is_empty() && (!no_whitespace(value) || !release_metadata::docker_tag(value)) {
            return Err(deny(
                "Docker version or distro is not a valid single-line tag",
            ));
        }
    }
    for line in field(input, "EXTRA_TAGS")?.lines() {
        let line = line.trim();
        if !line.is_empty() && !line.starts_with('#') && !release_metadata::docker_tag(line) {
            return Err(deny("An extra Docker tag is invalid"));
        }
    }
    Ok(())
}

fn runner(value: &str) -> Result<Value> {
    admission::runner(value, true)
        .map_err(|_| deny("A matrix runner is not a validated label or nonempty label array"))?;
    if value.starts_with('[') {
        serde_json::from_str(value).map_err(|_| deny("Matrix runner JSON is malformed"))
    } else {
        Ok(json!(value))
    }
}

pub fn docker_resolve(input: &Value) -> Result<Value> {
    let push = field(input, "PUSH")?;
    delivery_files::boolean(push)?;
    let auto = delivery_files::boolean(field(input, "AUTO_RESOLVE")?)?;
    let multi = delivery_files::boolean(field(input, "INPUT_MULTI_ARCH")?)?;
    let version = field(input, "IMAGE_VERSION")?;
    if version.is_empty() || !no_whitespace(version) || !release_metadata::docker_tag(version) {
        return Err(deny("No valid resolved Docker image version is available"));
    }
    let date = field(input, "BUILD_DATE")?;
    if date.contains(['\n', '\r', '\0']) {
        return Err(deny("Docker build date must be single-line"));
    }
    let amd64 = runner(field(input, "VARS_RUNNER_X64")?)?;
    let arm64 = runner(field(input, "VARS_RUNNER_ARM64")?)?;
    let mut include = vec![json!({"arch":"amd64","runner":amd64,"platform":"linux/amd64"})];
    if multi {
        include.push(json!({"arch":"arm64","runner":arm64,"platform":"linux/arm64"}));
    }
    Ok(json!({
        "push":push,"image_version":version,"build_date":date,
        "matrix":{"include":include},
        "extra_tags":field(input,if auto {"RESOLVED_EXTRA_TAGS"} else {"INPUT_EXTRA_TAGS"})?
    }))
}

pub fn docker_platform(override_value: &str, matrix: &str) -> Result<String> {
    let value = if override_value.is_empty() {
        matrix
    } else {
        override_value
    };
    if value.is_empty() || value.contains(['\n', '\r', '\0']) {
        return Err(deny("The build platform is empty or not single-line"));
    }
    Ok(value.into())
}

pub fn digest_filename(digest: &str) -> Result<String> {
    let value = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| deny("Build did not acknowledge a SHA256 digest"))?;
    if !crate::workflow_platform::valid_sha256(value) {
        return Err(deny("Build digest is not exact lowercase SHA256"));
    }
    Ok(value.into())
}

pub fn verify_digest_names(names: &[String], expected: usize) -> Result<()> {
    if ![1, 2].contains(&expected)
        || names.len() != expected
        || names
            .iter()
            .any(|name| !crate::workflow_platform::valid_sha256(name))
        || names.iter().collect::<BTreeSet<_>>().len() != names.len()
    {
        return Err(deny(
            "Downloaded digests do not match the exact expected architecture set",
        ));
    }
    Ok(())
}

fn matches(pattern: &str, value: &str) -> bool {
    Regex::new(pattern)
        .expect("fixed workflow validation expression")
        .is_match(value)
}

pub fn pages_preflight(input: &Value, token: &str) -> Result<()> {
    if !matches(
        r"^[a-z0-9]([a-z0-9-]{0,56}[a-z0-9])?$",
        field(input, "PROJECT_NAME")?,
    ) {
        return Err(deny("A valid Cloudflare Pages project name is required"));
    }
    if !no_whitespace(token) {
        return Err(deny(
            "CLOUDFLARE_API_TOKEN must be nonempty without whitespace",
        ));
    }
    let environment = field(input, "DEPLOYMENT_ENVIRONMENT")?;
    if !environment.is_empty() && !matches(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$", environment) {
        return Err(deny("The GitHub deployment environment name is invalid"));
    }
    for key in ["PUBLIC_DIR", "DEPLOY_DIR"] {
        delivery_files::relative_path(field(input, key)?, false)?;
    }
    if !field(input, "WORKING_DIRECTORY")?.is_empty() {
        delivery_files::relative_path(field(input, "WORKING_DIRECTORY")?, false)?;
    }
    let branch = field(input, "BRANCH")?;
    if !branch.is_empty() && !matches(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$", branch) {
        return Err(deny("The Pages branch name is invalid"));
    }
    let override_value = field(input, "DEPLOY_OVERRIDE")?;
    if !override_value.is_empty() {
        delivery_files::boolean(override_value)?;
    }
    let wrangler = field(input, "WRANGLER_VERSION")?;
    if !wrangler.is_empty() && !no_whitespace(wrangler) {
        return Err(deny(
            "The Wrangler version must be single-line without whitespace",
        ));
    }
    let required_url = flag(input, "GENERATE_SITEMAP")?
        || flag(input, "GENERATE_ROBOTS")?
        || flag(input, "GENERATE_SECURITY_TXT")?;
    let site = field(input, "SITE_URL")?;
    if (required_url && site.is_empty())
        || (!site.is_empty() && !matches(r"^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[^\s]*)?$", site))
    {
        return Err(deny(
            "An absolute HTTP(S) site URL is required for the selected generators",
        ));
    }
    if flag(input, "GENERATE_SECURITY_TXT")?
        && !matches(
            r"^(mailto:[^\s@]+@[^\s@]+|https?://[^\s]+|[^\s@]+@[^\s@]+)$",
            field(input, "SECURITY_CONTACT")?,
        )
    {
        return Err(deny("security_contact must be an email or HTTP(S) URL"));
    }
    if flag(input, "GENERATE_MANIFEST")? {
        if field(input, "MANIFEST_NAME")?.is_empty() {
            return Err(deny(
                "manifest_name is required when manifest generation is enabled",
            ));
        }
        for key in ["MANIFEST_THEME_COLOR", "MANIFEST_BACKGROUND_COLOR"] {
            let value = field(input, key)?;
            if !value.is_empty()
                && !matches(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$", value)
            {
                return Err(deny("Manifest colors must retain their CSS hex shape"));
            }
        }
        let direction = field(input, "MANIFEST_DIR")?;
        if !direction.is_empty() && !["ltr", "rtl", "auto"].contains(&direction) {
            return Err(deny("Manifest direction must be ltr, rtl or auto"));
        }
        let language = field(input, "MANIFEST_LANG")?;
        if !language.is_empty() && !matches(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$", language) {
            return Err(deny("Manifest language is not a supported BCP47 tag"));
        }
        let orientation = field(input, "MANIFEST_ORIENTATION")?;
        if !orientation.is_empty()
            && ![
                "any",
                "natural",
                "landscape",
                "landscape-primary",
                "landscape-secondary",
                "portrait",
                "portrait-primary",
                "portrait-secondary",
            ]
            .contains(&orientation)
        {
            return Err(deny("Manifest orientation is invalid"));
        }
    }
    let artifact = field(input, "DEPLOY_ARTIFACT_NAME")?;
    if !artifact.is_empty() {
        if !matches(r"^[A-Za-z0-9._-][A-Za-z0-9._ -]{0,255}$", artifact) {
            return Err(deny("Artifact staging requires a valid artifact name"));
        }
        for key in ["PREBUILD_COMMAND", "COPY_FILES", "COPY_DIRS"] {
            if !field(input, key)?.is_empty() {
                return Err(deny("Artifact staging excludes prebuild and copy inputs"));
            }
        }
    }
    if flag(input, "GENERATE_HEADERS")? {
        let mut none = false;
        let mut other = false;
        for value in field(input, "HEADERS_PRESETS")?.split(',') {
            match value.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "none" => none = true,
                "security" | "cache" | "cors-fonts" | "opkg-feed" => other = true,
                _ => return Err(deny("A headers preset is unsupported")),
            }
        }
        if none && other {
            return Err(deny("The none headers preset must appear alone"));
        }
        let age = field(input, "HEADERS_HSTS_MAX_AGE")?;
        if age.is_empty() || !age.bytes().all(|c| c.is_ascii_digit()) {
            return Err(deny("HSTS max-age must be a nonnegative integer"));
        }
        let assets = field(input, "HEADERS_CACHE_ASSETS_PATTERN")?;
        if !["/", "http://", "https://"]
            .iter()
            .any(|prefix| assets.starts_with(prefix))
        {
            return Err(deny(
                "Headers asset pattern must begin with a path or HTTP(S) URL",
            ));
        }
    }
    Ok(())
}

pub fn pages_account(http: &impl JsonHttp) -> Result<String> {
    let response = http.request("GET", "/client/v4/accounts", None)?;
    if response.status != 200 || response.body["success"] != true {
        return Err(deny(
            "Cloudflare account lookup failed; no account was selected",
        ));
    }
    let accounts = response.body["result"].as_array().filter(|accounts| accounts.len() == 1)
        .ok_or_else(|| deny("Account lookup must return exactly one account; configure an explicit account otherwise"))?;
    let value = accounts[0]["id"]
        .as_str()
        .ok_or_else(|| deny("Account metadata has no valid identifier"))?;
    if !matches(r"^[0-9a-f]{32}$", value.trim()) {
        return Err(deny(
            "Account metadata has no valid lowercase hexadecimal identifier",
        ));
    }
    Ok(value.trim().into())
}

pub struct AiBindingInput {
    pub account: String,
    pub project: String,
    pub branch: String,
    pub ref_name: String,
    pub requested: String,
}

pub struct AiBindingResult {
    pub changed: bool,
    pub skipped: bool,
    pub environment: String,
    pub bindings: Vec<String>,
    pub added: Vec<String>,
}

pub fn pages_ai_bindings(http: &impl JsonHttp, input: &AiBindingInput) -> Result<AiBindingResult> {
    let account = provider_release::cloudflare_id(&input.account, "", "account")?;
    let project = input.project.trim();
    if !matches(r"^[a-z0-9]([a-z0-9-]{0,56}[a-z0-9])?$", project) || input.requested.len() > 262_144
    {
        return Err(deny("AI binding project or configuration is invalid"));
    }
    let requested: Vec<String> = serde_json::from_str(&input.requested)
        .map_err(|_| deny("ai_bindings must be a nonempty JSON string array"))?;
    if requested.is_empty() || requested.len() > 256 {
        return Err(deny("AI binding requests must be nonempty and bounded"));
    }
    let mut names = Vec::new();
    for name in requested {
        if !matches(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$", &name) {
            return Err(deny("An AI binding name is invalid"));
        }
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let path = format!("/client/v4/accounts/{account}/pages/projects/{project}");
    let current = http.request("GET", &path, None)?;
    if current.status == 404 {
        return Ok(AiBindingResult {
            changed: false,
            skipped: true,
            environment: String::new(),
            bindings: vec![],
            added: vec![],
        });
    }
    if current.status != 200 || current.body["success"] != true {
        return Err(deny(
            "Pages project lookup failed; bindings were not reconciled",
        ));
    }
    let result = current.body["result"]
        .as_object()
        .ok_or_else(|| deny("Pages project metadata is malformed"))?;
    let production = result
        .get("production_branch")
        .and_then(Value::as_str)
        .ok_or_else(|| deny("Pages production branch could not be assessed"))?
        .trim();
    let branch = if input.branch.is_empty() {
        &input.ref_name
    } else {
        &input.branch
    }
    .trim();
    let environment = if !branch.is_empty() && branch == production {
        "production"
    } else {
        "preview"
    };
    let deployment = match result.get("deployment_configs") {
        None | Some(Value::Null) => None,
        Some(Value::Object(value)) => Some(value),
        Some(_) => return Err(deny("Pages deployment configuration is malformed")),
    };
    let configuration = match deployment.and_then(|value| value.get(environment)) {
        None | Some(Value::Null) => None,
        Some(Value::Object(value)) => Some(value),
        Some(_) => return Err(deny("Pages environment configuration is malformed")),
    };
    let config = configuration.and_then(|value| value.get("ai_bindings"));
    let mut merged = match config {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(bindings)) => bindings.clone(),
        Some(_) => return Err(deny("Existing AI binding metadata is not an object")),
    };
    let existing: Vec<_> = merged.keys().cloned().collect();
    let mut added = Vec::new();
    for name in &names {
        if !merged.contains_key(name) {
            merged.insert(name.clone(), json!({}));
            added.push(name.clone());
        }
    }
    let changed = !added.is_empty();
    if changed {
        let response = http.request(
            "PATCH",
            &path,
            Some(&json!({
                "deployment_configs": {environment: {"ai_bindings": merged}}
            })),
        )?;
        if response.status != 200 || response.body["success"] != true {
            return Err(deny(
                "AI binding mutation failed or its outcome is unknown; inspect before retry",
            ));
        }
        let acknowledged = response.body["result"]["deployment_configs"][environment]["ai_bindings"]
            .as_object()
            .filter(|bindings| names.iter().chain(existing.iter()).all(|name| bindings.contains_key(name)))
            .ok_or_else(|| deny("AI binding outcome is unknown; the acknowledgment did not confirm the requested additive state"))?;
        merged = acknowledged.clone();
    }
    let mut bindings: Vec<_> = merged.keys().cloned().collect();
    bindings.sort();
    Ok(AiBindingResult {
        changed,
        skipped: false,
        environment: environment.into(),
        bindings,
        added,
    })
}

pub fn pages_purge_gate(
    deploy: &str,
    outcome: &str,
    requested: &str,
    zone: &str,
    site: &str,
) -> (bool, &'static str) {
    if deploy != "true" {
        return (false, "deploy-skipped");
    }
    if outcome != "success" {
        return (
            false,
            match outcome {
                "failure" => "deploy-failure",
                "cancelled" => "deploy-cancelled",
                "skipped" => "deploy-skipped",
                _ => "deploy-unknown",
            },
        );
    }
    if requested != "true" {
        return (false, "opt-out");
    }
    if !strip_space(zone).is_empty() {
        return (true, "explicit-zone-id");
    }
    if !site.is_empty() {
        return (true, "autoresolve-from-site-url");
    }
    (false, "no-zone-source")
}

fn display(input: &Value, key: &str) -> String {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("Not Assessed")
        .into()
}

fn link(value: &str, title: &str) -> String {
    if matches(
        r"^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9_./~%:+?=&@#-]*)?$",
        value,
    ) {
        format!(
            "[{}]({value})",
            crate::report::cell(&crate::report::esc(title))
        )
    } else {
        crate::workflow_platform::code(value)
    }
}

pub fn human_bytes(bytes: u64) -> String {
    let mut value = bytes as f64;
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut unit = 0;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2}{}", units[unit])
}

pub fn docker_build_summary(input: &Value) -> String {
    use crate::workflow_platform::{code, table};
    let mut rows = vec![
        ("Architecture", code(&display(input, "ARCH"))),
        ("Platform", code(&display(input, "PLATFORM"))),
        ("Image", code(&display(input, "IMAGE_REF"))),
        ("Version", code(&display(input, "IMAGE_VERSION"))),
        (
            "Mode",
            code(if input["PUSH"] == "true" {
                "push-by-digest"
            } else {
                "validation-only"
            }),
        ),
        ("Build status", code(&display(input, "BUILD_STATUS"))),
    ];
    for (key, label) in [
        ("DIGEST", "Manifest digest"),
        ("CONFIG_DIGEST", "Config digest"),
    ] {
        if input[key].as_str().is_some_and(|value| !value.is_empty()) {
            rows.push((label, code(&display(input, key))));
        }
    }
    rows.push(("Compressed size", code(&display(input, "IMAGE_SIZE_HUMAN"))));
    rows.push(("Build date", code(&display(input, "BUILD_DATE"))));
    table(
        &format!("Docker build \u{2014} {}", code(&display(input, "ARCH"))),
        &rows,
    )
}

pub fn docker_manifest_summary(input: &Value) -> String {
    use crate::workflow_platform::{code, table};
    let mut report = table(
        "Docker Build Summary",
        &[
            ("Image", code(&display(input, "IMAGE_REF"))),
            ("Version", code(&display(input, "IMAGE_VERSION"))),
            ("Latest tag", code(&display(input, "TAG_LATEST"))),
            ("Build date", code(&display(input, "BUILD_DATE"))),
            ("Architectures", code(&display(input, "DIGEST_COUNT"))),
            ("Index digest", code(&display(input, "INDEX_DIGEST"))),
            (
                "Total compressed",
                code(&display(input, "TOTAL_SIZE_HUMAN")),
            ),
            (
                "Registry",
                link(
                    &format!(
                        "https://hub.docker.com/r/{}/{}",
                        display(input, "NAMESPACE"),
                        display(input, "IMAGE_NAME")
                    ),
                    "Docker Hub",
                ),
            ),
            (
                "Source",
                code(&format!(
                    "{}@{} ({})",
                    display(input, "SOURCE_REPO"),
                    display(input, "SOURCE_SHA"),
                    display(input, "SOURCE_REF")
                )),
            ),
        ],
    );
    if let Some(sizes) = input["PER_ARCH_SIZES"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        report.push_str("\n### Per-architecture images\n\n| Architecture | Compressed size | Digest |\n|---|---|---|\n");
        for line in sizes.lines() {
            let columns: Vec<_> = line.split('\t').collect();
            if columns.len() != 3 || digest_filename(columns[2]).is_err() {
                report.push_str("| Not Assessed | Invalid size metadata | Not Assessed |\n");
                continue;
            }
            match columns[1].parse::<u64>() {
                Ok(bytes) => report.push_str(&format!(
                    "| {} | {} | {} |\n",
                    code(columns[0]),
                    code(&human_bytes(bytes)),
                    code(columns[2])
                )),
                Err(_) => {
                    report.push_str("| Not Assessed | Invalid size metadata | Not Assessed |\n")
                }
            }
        }
    }
    let image = display(input, "IMAGE_REF");
    if let Some(tags) = input["APPLIED_TAGS"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        report.push_str("\n### Applied tags\n\n");
        for tag in tags.lines().filter(|value| !value.is_empty()) {
            if release_metadata::docker_tag(tag) {
                report.push_str(&format!("- {}\n", code(&format!("{image}:{tag}"))));
            } else {
                report.push_str("- Not Assessed: invalid applied tag metadata\n");
            }
        }
        report.push_str("\n### Pull commands\n\n");
        for tag in tags
            .lines()
            .filter(|value| release_metadata::docker_tag(value))
        {
            report.push_str(&format!(
                "- {}\n",
                code(&format!("docker pull {image}:{tag}"))
            ));
        }
        if let Some(digest) = input["INDEX_DIGEST"]
            .as_str()
            .filter(|value| digest_filename(value).is_ok())
        {
            report.push_str(&format!(
                "- {}\n",
                code(&format!("docker pull {image}@{digest}"))
            ));
        }
    }
    crate::report::redact(&report, "***")
}

pub fn docker_scout_summary(input: &Value) -> String {
    use crate::workflow_platform::{code, table};
    let published = input["MODE"] == "published";
    let mut rows = vec![
        ("Image", code(&display(input, "IMAGE"))),
        ("Command", code(&display(input, "COMMAND"))),
        ("Severities", code(&display(input, "SEVERITIES"))),
        ("Status", code(&display(input, "STATUS"))),
    ];
    if published {
        rows.push(("SARIF requested", code(&display(input, "SARIF_REQUESTED"))));
        rows.push(("Recorded to", code(&display(input, "RECORD_ENV"))));
    }
    table(
        if published {
            "Docker Scout (published)"
        } else {
            "Docker Scout (PR)"
        },
        &rows,
    )
}

pub fn pages_summary(input: &Value) -> String {
    use crate::workflow_platform::{code, table};
    table(
        "Cloudflare Pages Deploy",
        &[
            ("Project", code(&display(input, "PROJECT_NAME"))),
            ("Deployment intent", code(&display(input, "DEPLOYED"))),
            (
                "Actual deploy outcome",
                code(&display(input, "DEPLOY_OUTCOME")),
            ),
            ("Deploy dir", code(&display(input, "DEPLOY_DIR"))),
            ("Branch", code(&display(input, "BRANCH"))),
            (
                "GitHub env",
                code(&display(input, "DEPLOYMENT_ENVIRONMENT")),
            ),
            ("Pages env", code(&display(input, "PAGES_ENVIRONMENT"))),
            (
                "Site URL",
                link(&display(input, "SITE_URL"), &display(input, "SITE_URL")),
            ),
            (
                "Deployment URL",
                link(
                    &display(input, "DEPLOYMENT_URL"),
                    &display(input, "DEPLOYMENT_URL"),
                ),
            ),
            (
                "Alias URL",
                link(
                    &display(input, "DEPLOYMENT_ALIAS"),
                    &display(input, "DEPLOYMENT_ALIAS"),
                ),
            ),
            ("Deployment ID", code(&display(input, "DEPLOYMENT_ID"))),
            ("Cache purged", code(&display(input, "PURGED"))),
            ("Purge decision", code(&display(input, "PURGE_DECISION"))),
            ("Purge reason", code(&display(input, "PURGE_REASON"))),
            ("Purge HTTP", code(&display(input, "PURGE_HTTP"))),
        ],
    )
}
