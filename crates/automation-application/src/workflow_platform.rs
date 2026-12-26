use automation_domain::PolicyError;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub type Result<T> = std::result::Result<T, PolicyError>;
pub const OPENWRT_PACKAGE_PATH: &str = "utils/readsb-wiedehopf/Makefile";
pub const OPENWRT_PROJECT: &str = "wiedehopf/readsb";
pub const OPENWRT_PACKAGE: &str = "readsb-wiedehopf";
pub const OPENWRT_BRANCH_PREFIX: &str = "readsb-wiedehopf/bump-";

fn deny(message: &str) -> PolicyError {
    PolicyError(message.into())
}

fn stripped(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
}

fn token_valid(token: &str) -> bool {
    !token.is_empty() && !token.contains([' ', '\n', '\r', '\t', '\0'])
}

fn single_line(value: &str, spaces: bool) -> bool {
    !value.contains(['\n', '\r', '\t', '\0']) && (spaces || !value.contains(' '))
}

fn target_slug(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub(crate) fn block_slug(value: &str) -> bool {
    !value.is_empty()
        && value.split(['.', '_', '-']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

pub struct BlockInput {
    pub block_name: String,
    pub namespace: String,
    pub version_source: String,
    pub version: String,
}

pub fn block_preflight(input: &BlockInput, token: &str) -> Result<()> {
    if !block_slug(&input.block_name) || !block_slug(&input.namespace) {
        return Err(deny(
            "Block and namespace must be valid lowercase Balena slugs",
        ));
    }
    if !token_valid(token) {
        return Err(deny(
            "A single-line BALENA_API_TOKEN without whitespace is required",
        ));
    }
    if !["auto", "dockerfile", "file", "git_tag", "sha"].contains(&input.version_source.as_str()) {
        return Err(deny("Unsupported block version_source"));
    }
    if !input.version.is_empty() && !single_line(&input.version, false) {
        return Err(deny(
            "Explicit block version must be single-line without whitespace",
        ));
    }
    Ok(())
}

pub fn block_release(
    publish: &str,
    version: &str,
    build_date: &str,
    name: &str,
    namespace: &str,
) -> Result<Value> {
    if !["true", "false"].contains(&publish)
        || !single_line(version, false)
        || !single_line(build_date, true)
        || !block_slug(name)
        || !block_slug(namespace)
    {
        return Err(deny("Resolved block release context is invalid"));
    }
    Ok(json!({
        "publish": publish, "version": version, "build_date": build_date,
        "fleet": format!("{namespace}/{name}")
    }))
}

pub fn validate_balena_sync_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains("..")
        || path.contains('\0')
        || path
            .split('/')
            .any(|part| part.eq_ignore_ascii_case(".git"))
    {
        return Err(deny(
            "balena_yml_path must remain a repository-relative manifest path",
        ));
    }
    Ok(())
}

pub fn sync_balena_text(original: &str, version: &str) -> Result<String> {
    if version.is_empty()
        || !version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
    {
        return Err(deny("Refusing to write an unsafe manifest version"));
    }
    let mut count = 0;
    let mut updated = String::new();
    for line in original.split_terminator('\n') {
        if line.starts_with("version:") {
            count += 1;
            updated.push_str(&format!("version: {version}"));
        } else {
            updated.push_str(line);
        }
        updated.push('\n');
    }
    if count != 1 {
        return Err(deny(
            "A single existing top-level manifest version is required",
        ));
    }
    Ok(updated)
}

pub struct FleetPlanInput {
    pub targets: String,
    pub target_filter: String,
    pub block_name: String,
    pub block_version: String,
    pub block_type: String,
    pub assets_repository_url: String,
    pub balena_yml_path: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FleetTarget {
    name: String,
    fleet: String,
    default_device_type: String,
    supported_device_types: String,
    #[serde(default)]
    labels: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    post_provisioning: String,
}

pub fn fleet_plan(input: &FleetPlanInput, token: &str) -> Result<Value> {
    for value in [&input.block_name, &input.block_version, &input.block_type] {
        if stripped(value).is_empty() || !single_line(stripped(value), true) {
            return Err(deny(
                "Block name, version and type must be nonempty single-line values",
            ));
        }
    }
    if !token_valid(token) {
        return Err(deny(
            "A single-line BALENA_API_TOKEN without whitespace is required",
        ));
    }
    let assets = stripped(&input.assets_repository_url);
    if !assets.is_empty() && !assets.starts_with("https://") {
        return Err(deny("assets_repository_url must start with HTTPS"));
    }
    let output = stripped(&input.balena_yml_path);
    if output.is_empty() || output.starts_with('/') || output.split('/').any(|p| p == "..") {
        return Err(deny("balena_yml_path must be repository-relative"));
    }
    if input.targets.len() > 262_144 {
        return Err(deny("Fleet target configuration exceeds its byte budget"));
    }
    let mut targets: Vec<FleetTarget> = serde_json::from_str(stripped(&input.targets))
        .map_err(|_| deny("targets must be a nonempty array of supported target objects"))?;
    if targets.is_empty() || targets.len() > 256 {
        return Err(deny("Fleet targets must fit a nonempty GitHub matrix"));
    }
    let mut seen = BTreeSet::new();
    for target in &mut targets {
        target.name = stripped(&target.name).into();
        target.fleet = stripped(&target.fleet).into();
        target.default_device_type = stripped(&target.default_device_type).into();
        let fleet: Vec<_> = target.fleet.split('/').collect();
        if !target_slug(&target.name)
            || !seen.insert(target.name.clone())
            || fleet.len() != 2
            || !fleet.iter().all(|value| target_slug(value))
            || !target_slug(&target.default_device_type)
        {
            return Err(deny(
                "Fleet target names, fleet or default device type are invalid or duplicated",
            ));
        }
        let devices: Vec<_> = target
            .supported_device_types
            .split(',')
            .map(stripped)
            .filter(|value| !value.is_empty())
            .collect();
        if devices.is_empty()
            || !devices.iter().all(|value| target_slug(value))
            || !devices.contains(&target.default_device_type.as_str())
        {
            return Err(deny(
                "The default device must appear in the supported device-type list",
            ));
        }
        target.supported_device_types = devices.join(",");
    }
    let filter = stripped(&input.target_filter);
    if !filter.is_empty() && !filter.eq_ignore_ascii_case("all") {
        let wanted: BTreeSet<_> = filter
            .split(',')
            .map(stripped)
            .filter(|value| !value.is_empty())
            .collect();
        if !wanted.iter().all(|value| seen.contains(*value)) {
            return Err(deny("target_filter contains an unknown target"));
        }
        targets.retain(|target| wanted.contains(target.name.as_str()));
    }
    if targets.is_empty() {
        return Err(deny("No fleet targets were selected"));
    }
    let names: Vec<_> = targets.iter().map(|target| target.name.as_str()).collect();
    Ok(json!({
        "matrix": {"include": targets}, "count": names.len(), "selected": names
    }))
}

pub struct FleetTemplateInput {
    pub name: String,
    pub fleet: String,
    pub labels: String,
    pub default_device_type: String,
    pub supported_device_types: String,
    pub description: String,
    pub post_provisioning: String,
    pub description_template: String,
    pub post_provisioning_template: String,
}

pub fn fleet_templates(input: &FleetTemplateInput) -> Result<Value> {
    let context = BTreeMap::from([
        ("name", input.name.as_str()),
        ("fleet", input.fleet.as_str()),
        ("labels", input.labels.as_str()),
        ("default_device_type", input.default_device_type.as_str()),
        (
            "supported_device_types",
            input.supported_device_types.as_str(),
        ),
    ]);
    let token = Regex::new(r"\{\{\s*([^}\s]+)\s*\}\}").expect("fixed fleet template expression");
    let key = Regex::new(r"^[a-z][a-z0-9_]*$").expect("fixed fleet key expression");
    let render = |template: &str| -> Result<String> {
        for matched in token.captures_iter(template) {
            if !key.is_match(&matched[1]) || !context.contains_key(&matched[1]) {
                return Err(deny("Fleet template references an invalid or unknown key"));
            }
        }
        Ok(token
            .replace_all(template, |matched: &regex::Captures<'_>| {
                context[&matched[1]]
            })
            .into_owned())
    };
    Ok(json!({
        "description": if input.description.is_empty() {
            render(&input.description_template)?
        } else { input.description.clone() },
        "post_provisioning": if input.post_provisioning.is_empty() {
            render(&input.post_provisioning_template)?
        } else { input.post_provisioning.clone() }
    }))
}

pub struct OpenWrtConfig {
    pub upstream_owner: String,
    pub upstream_repo: String,
    pub upstream_branch: String,
    pub fork_owner: String,
    pub fork_repo: String,
    pub package_path: String,
}

pub struct OpenWrtRequest {
    pub input_version: String,
    pub dispatch_version: String,
    pub source_repository: String,
}

pub fn openwrt_preflight(config: &OpenWrtConfig, token: &str, source: &str) -> Result<()> {
    if !token_valid(token)
        || ![
            &config.upstream_owner,
            &config.upstream_repo,
            &config.fork_owner,
            &config.fork_repo,
        ]
        .iter()
        .all(|value| target_slug(value))
        || !git_branch(&config.upstream_branch)
        || config.package_path != OPENWRT_PACKAGE_PATH
    {
        return Err(deny(
            "OpenWrt proposal credentials, repository, branch or fixed package path are invalid",
        ));
    }
    let fork = format!("{}/{}", config.fork_owner, config.fork_repo).to_ascii_lowercase();
    let upstream =
        format!("{}/{}", config.upstream_owner, config.upstream_repo).to_ascii_lowercase();
    if fork == upstream || (!source.is_empty() && fork == source.to_ascii_lowercase()) {
        return Err(deny("OpenWrt writes must target a distinct bot-owned fork"));
    }
    Ok(())
}

fn git_branch(value: &str) -> bool {
    !value.is_empty()
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._/-".contains(&c))
        && !value.contains("..")
        && !value.contains("//")
        && value
            .split('/')
            .all(|part| !part.is_empty() && !part.ends_with('.') && !part.ends_with(".lock"))
}

#[derive(Deserialize)]
pub struct UpstreamRelease {
    pub draft: bool,
    pub prerelease: bool,
    pub tag_name: String,
    pub published_at: Option<String>,
}

pub struct ResolvedVersion {
    pub version: String,
    pub source: &'static str,
}

pub fn resolve_openwrt_version(
    input: &str,
    dispatch: &str,
    releases: &[UpstreamRelease],
) -> Result<ResolvedVersion> {
    let (tag, source) = if !input.is_empty() {
        (input, "workflow_dispatch input")
    } else if !dispatch.is_empty() {
        (dispatch, "repository_dispatch payload")
    } else {
        let mut candidates: Vec<_> = releases
            .iter()
            .filter(|release| {
                let tag = release.tag_name.to_ascii_lowercase();
                !release.draft
                    && !release.prerelease
                    && !["-rc", "-beta", "-alpha", "-pre"]
                        .iter()
                        .any(|marker| tag.contains(marker))
            })
            .collect();
        candidates.sort_by(|left, right| left.published_at.cmp(&right.published_at));
        candidates.reverse();
        let newest = candidates
            .first()
            .ok_or_else(|| deny("No non-prerelease readsb release could be assessed"))?;
        (newest.tag_name.as_str(), "latest non-prerelease release")
    };
    let version = tag.strip_prefix('v').unwrap_or(tag);
    if version
        .as_bytes()
        .first()
        .is_none_or(|c| !c.is_ascii_digit())
        || !version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c))
        || version.contains("..")
        || version.ends_with('.')
        || version.ends_with(".lock")
    {
        return Err(deny("Resolved readsb version is not a safe release tag"));
    }
    Ok(ResolvedVersion {
        version: version.into(),
        source,
    })
}

pub fn current_openwrt_version(makefile: &str) -> Result<String> {
    makefile
        .split('\n')
        .find_map(|line| line.strip_prefix("PKG_VERSION:="))
        .filter(|version| !version.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| deny("The upstream Makefile has no exact PKG_VERSION field"))
}

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn rewrite_openwrt_makefile(original: &str, version: &str, digest: &str) -> Result<String> {
    resolve_openwrt_version(version, "", &[])?;
    if !valid_sha256(digest) {
        return Err(deny("Release archive digest is invalid"));
    }
    let values = [
        ("PKG_VERSION:=", version),
        ("PKG_RELEASE:=", "1"),
        ("PKG_HASH:=", digest),
    ];
    let mut counts = [0; 3];
    let mut changed = String::new();
    for line in original.split_inclusive('\n') {
        let mut replaced = false;
        for (index, (prefix, value)) in values.iter().enumerate() {
            if line.starts_with(prefix) {
                counts[index] += 1;
                changed.push_str(prefix);
                changed.push_str(value);
                if line.ends_with('\n') {
                    changed.push('\n');
                }
                replaced = true;
                break;
            }
        }
        if !replaced {
            changed.push_str(line);
        }
    }
    if counts != [1, 1, 1] {
        return Err(deny(
            "Only a Makefile with one of each fixed PKG field can be proposed",
        ));
    }
    Ok(changed)
}

#[derive(Default)]
pub struct OpenWrtProgress {
    pub target: Option<String>,
    pub current: Option<String>,
    pub source: Option<String>,
    pub changed: Option<bool>,
    pub sha256: Option<String>,
    pub existing_url: Option<String>,
    pub pr_url: Option<String>,
}

pub trait OpenWrtPort {
    fn releases(&mut self) -> Result<Vec<UpstreamRelease>>;
    fn current_makefile(&mut self, config: &OpenWrtConfig) -> Result<String>;
    fn release_hash(&mut self, version: &str) -> Result<String>;
    fn existing_pr(&mut self, config: &OpenWrtConfig, branch: &str) -> Result<Option<String>>;
    fn propose(&mut self, config: &OpenWrtConfig, progress: &OpenWrtProgress) -> Result<String>;
}

pub fn checked_pr_url(value: &str, config: &OpenWrtConfig) -> Result<()> {
    let expected = format!(
        "https://github.com/{}/{}/pull/",
        config.upstream_owner, config.upstream_repo
    )
    .to_ascii_lowercase();
    let value = value.to_ascii_lowercase();
    let number = value
        .strip_prefix(&expected)
        .filter(|number| !number.is_empty() && number.bytes().all(|c| c.is_ascii_digit()))
        .ok_or_else(|| deny("Pull-request acknowledgment could not be verified"))?;
    if number.bytes().all(|c| c == b'0') {
        return Err(deny("Pull-request acknowledgment has no valid identity"));
    }
    Ok(())
}

pub fn run_openwrt(
    config: &OpenWrtConfig,
    request: &OpenWrtRequest,
    token: &str,
    port: &mut impl OpenWrtPort,
    progress: &mut OpenWrtProgress,
) -> Result<()> {
    openwrt_preflight(config, token, &request.source_repository)?;
    let releases = if request.input_version.is_empty() && request.dispatch_version.is_empty() {
        port.releases()?
    } else {
        vec![]
    };
    let resolved =
        resolve_openwrt_version(&request.input_version, &request.dispatch_version, &releases)?;
    progress.target = Some(resolved.version);
    progress.source = Some(resolved.source.into());
    progress.current = Some(current_openwrt_version(&port.current_makefile(config)?)?);
    progress.changed = Some(progress.target != progress.current);
    if progress.changed == Some(false) {
        return Ok(());
    }
    let target = progress.target.as_deref().expect("resolved target");
    let hash = port.release_hash(target)?;
    if !valid_sha256(&hash) {
        return Err(deny("Release archive digest could not be verified"));
    }
    progress.sha256 = Some(hash);
    let branch = format!("{OPENWRT_BRANCH_PREFIX}{target}");
    if let Some(url) = port.existing_pr(config, &branch)? {
        checked_pr_url(&url, config)?;
        progress.existing_url = Some(url);
        return Ok(());
    }
    let url = port.propose(config, progress)?;
    checked_pr_url(&url, config)?;
    progress.pr_url = Some(url);
    Ok(())
}

fn summary_value(input: &Value, key: &str) -> String {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("Not Assessed")
        .to_owned()
}

pub(crate) fn code(value: &str) -> String {
    format!(
        "`{}`",
        crate::report::cell(&crate::report::esc(value)).replace('`', "&#96;")
    )
}

pub(crate) fn table(title: &str, rows: &[(&str, String)]) -> String {
    let mut result = format!("## {title}\n\n| Field | Value |\n|-------|-------|\n");
    for (name, value) in rows {
        result.push_str(&format!("| {name} | {value} |\n"));
    }
    crate::report::redact(&result, "***")
}

pub fn block_publication_summary(input: &Value, manifest_present: bool) -> String {
    let fleet = summary_value(input, "FLEET");
    let parts: Vec<_> = fleet.split('/').collect();
    let fleet = if parts.len() == 2 && parts.iter().all(|value| target_slug(value)) {
        format!(
            "[{}](https://dashboard.balena-cloud.com/fleets/{fleet})",
            code(&fleet)
        )
    } else {
        code("Not Assessed")
    };
    let cache = if input["CACHE_HIT"] == "true" {
        "yes (existing release reused)"
    } else if input["JOB_STATUS"] == "success"
        && input["RELEASE_ID"]
            .as_str()
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()))
    {
        "no (built and pushed)"
    } else {
        "Not Assessed (no confirmed successful release)"
    };
    let artifact = if manifest_present {
        format!(
            "{} (30-day retention)",
            code(&summary_value(input, "ARTIFACT_NAME"))
        )
    } else {
        "not produced (balena.yml missing at expected path)".into()
    };
    table(
        "Balena Block Publish",
        &[
            ("Block", code(&summary_value(input, "BLOCK_NAME"))),
            ("Fleet", fleet),
            ("Version", code(&summary_value(input, "VERSION"))),
            ("Build date", code(&summary_value(input, "BUILD_DATE"))),
            ("Commit SHA", code(&summary_value(input, "COMMIT_SHA"))),
            ("Source path", code(&summary_value(input, "SOURCE"))),
            ("balena.yml", code(&summary_value(input, "GENERATED_YML"))),
            (
                "Manifest path",
                code(&summary_value(input, "BALENA_YML_PATH")),
            ),
            ("Artifact", artifact),
            ("Mode", code(&summary_value(input, "MODE"))),
            ("Cache hit", cache.into()),
            ("Release ID", code(&summary_value(input, "RELEASE_ID"))),
            ("Job status", code(&summary_value(input, "JOB_STATUS"))),
        ],
    )
}

pub fn fleet_publication_summary(input: &Value) -> String {
    table(
        &format!(
            "Balena Fleet Deploy \u{2014} {}",
            code(&summary_value(input, "NAME"))
        ),
        &[
            ("Block", code(&summary_value(input, "BLOCK_NAME"))),
            (
                "Block version",
                code(&summary_value(input, "BLOCK_VERSION")),
            ),
            ("Fleet", code(&summary_value(input, "FLEET"))),
            (
                "Default device type",
                code(&summary_value(input, "DEFAULT_DEVICE_TYPE")),
            ),
            (
                "Supported device types",
                code(&summary_value(input, "SUPPORTED_DEVICE_TYPES")),
            ),
            ("Release ID", code(&summary_value(input, "RELEASE_ID"))),
            ("Status", code(&summary_value(input, "STATUS"))),
        ],
    )
}

pub fn openwrt_summary(config: &OpenWrtConfig, progress: &OpenWrtProgress) -> String {
    let assessed = |value: &Option<String>| code(value.as_deref().unwrap_or("Not Assessed"));
    let mut rows = vec![
        ("Upstream project", code(OPENWRT_PROJECT)),
        (
            "Target package",
            code(&format!(
                "{}/{}:{OPENWRT_PACKAGE_PATH}",
                config.upstream_owner, config.upstream_repo
            )),
        ),
        (
            "Resolved version",
            format!(
                "{} ({})",
                assessed(&progress.target),
                assessed(&progress.source)
            ),
        ),
        ("Current version", assessed(&progress.current)),
        (
            "Changed?",
            code(match progress.changed {
                Some(true) => "true",
                Some(false) => "false",
                None => "Not Assessed",
            }),
        ),
    ];
    if let Some(hash) = &progress.sha256 {
        rows.push(("sha256", code(hash)));
    }
    if let Some(url) = &progress.existing_url {
        rows.push(("Existing PR", url.clone()));
    }
    if let Some(url) = &progress.pr_url {
        rows.push(("Opened PR", url.clone()));
    }
    table(&format!("{OPENWRT_PACKAGE} bump"), &rows)
}
