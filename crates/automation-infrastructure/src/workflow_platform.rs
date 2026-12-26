use crate::{append, capture_sensitive, env, http, output};
use automation_application::{
    JsonHttp, Result,
    workflow_platform::{
        self as policy, BlockInput, FleetPlanInput, FleetTemplateInput, OpenWrtConfig, OpenWrtPort,
        OpenWrtProgress, OpenWrtRequest, UpstreamRelease,
    },
};
use automation_domain::PolicyError;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

fn deny(message: &str) -> PolicyError {
    PolicyError(message.into())
}

pub(crate) fn env_values(keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .map(|key| ((*key).into(), json!(env(key, ""))))
            .collect(),
    )
}

pub(crate) fn write_output(key: &str, value: &str) -> Result<()> {
    if env("GITHUB_OUTPUT", "").is_empty() {
        return Err(deny("GITHUB_OUTPUT is required for the workflow runtime"));
    }
    if value.contains(['\n', '\r']) {
        for _ in 0..8 {
            let mut bytes = [0_u8; 16];
            getrandom::fill(&mut bytes)
                .map_err(|_| deny("Output framing entropy is unavailable"))?;
            let delimiter = format!(
                "EOF_{}",
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            );
            if !value.contains(&delimiter) {
                return output(key, value, Some(&delimiter))
                    .map_err(|_| deny("Unable to publish a bounded workflow output"));
            }
        }
        Err(deny(
            "Unable to obtain collision-free workflow output framing",
        ))
    } else {
        output(key, value, None).map_err(|_| deny("Unable to publish workflow output"))
    }
}

pub(crate) fn summary(value: &str) -> Result<()> {
    let path = env("GITHUB_STEP_SUMMARY", "");
    if path.is_empty() {
        return Err(deny("GITHUB_STEP_SUMMARY is required"));
    }
    let mut value = automation_application::report::redact(value, "***");
    for key in [
        "OPENWRT_PR_TOKEN",
        "BALENA_API_TOKEN",
        "GH_TOKEN",
        "GITHUB_TOKEN",
    ] {
        let secret = env(key, "");
        if secret.len() >= 8 {
            value = value.replace(&secret, "***");
        }
    }
    append(&path, &value).map_err(|_| deny("Unable to publish the redacted workflow summary"))
}

pub(crate) fn root() -> Result<PathBuf> {
    fs::canonicalize(env("GITHUB_WORKSPACE", "."))
        .map_err(|_| deny("The caller workspace is unavailable"))
}

pub(crate) fn contained_file(root: &Path, relative: &str, limit: u64) -> Result<PathBuf> {
    let path = fs::canonicalize(root.join(relative))
        .map_err(|_| deny("The reviewed repository file is unavailable"))?;
    let metadata =
        fs::metadata(&path).map_err(|_| deny("Unable to inspect the reviewed repository file"))?;
    if !path.starts_with(root) || !metadata.is_file() || metadata.len() > limit {
        return Err(deny(
            "The repository file escapes its scope or exceeds its byte budget",
        ));
    }
    Ok(path)
}

pub(crate) fn atomic_write(path: &Path, value: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| deny("Repository file has no parent"))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| deny("Unable to prepare the scoped repository update"))?;
    file.write_all(value.as_bytes())
        .and_then(|_| file.flush())
        .map_err(|_| deny("Unable to write the scoped repository update"))?;
    file.persist(path)
        .map_err(|_| deny("Unable to install the scoped repository update"))?;
    Ok(())
}

pub fn block_preflight() -> Result<u8> {
    policy::block_preflight(
        &BlockInput {
            block_name: env("BLOCK_NAME", ""),
            namespace: env("BALENA_NAMESPACE", ""),
            version_source: env("VERSION_SOURCE", ""),
            version: env("VERSION", ""),
        },
        &env("BALENA_API_TOKEN", ""),
    )?;
    Ok(0)
}

pub fn block_resolve() -> Result<u8> {
    let value = policy::block_release(
        &env("PUBLISH", ""),
        &env("VERSION", ""),
        &env("BUILD_DATE", ""),
        &env("BLOCK_NAME", ""),
        &env("BALENA_NAMESPACE", ""),
    )?;
    for key in ["publish", "version", "fleet", "build_date"] {
        write_output(
            key,
            value[key]
                .as_str()
                .ok_or_else(|| deny("Resolved block output is invalid"))?,
        )?;
    }
    Ok(0)
}

fn local_git(directory: &Path, args: &[&str], label: &str) -> Result<String> {
    let result = capture_sensitive(
        Command::new("git")
            .arg("--no-pager")
            .args(args)
            .current_dir(directory)
            .env("GIT_TERMINAL_PROMPT", "0"),
        Duration::from_secs(120),
        None,
    )?;
    if !result.success {
        return Err(PolicyError(format!(
            "{label} failed; raw Git diagnostics were withheld"
        )));
    }
    Ok(result.stdout)
}

pub fn sync_manifest() -> Result<u8> {
    let relative = env("BALENA_YML", "");
    policy::validate_balena_sync_path(&relative)?;
    let root = root()?;
    let file = contained_file(&root, &relative, 1024 * 1024)?;
    let original =
        fs::read_to_string(&file).map_err(|_| deny("Unable to read the Balena manifest"))?;
    let version = env("VERSION", "");
    let branch = env("GITHUB_REF_NAME", "");
    if branch.is_empty() || branch.contains(['\n', '\r', '\0']) {
        return Err(deny("The default-branch publication target is unavailable"));
    }
    local_git(
        &root,
        &["check-ref-format", &format!("refs/heads/{branch}")],
        "Publication branch validation",
    )?;
    let changed = policy::sync_balena_text(&original, &version)?;
    if original == changed {
        println!("The reviewed Balena manifest already has the requested version.");
        return Ok(0);
    }
    atomic_write(&file, &changed)?;
    local_git(
        &root,
        &["config", "user.name", "github-actions[bot]"],
        "Commit identity",
    )?;
    local_git(
        &root,
        &[
            "config",
            "user.email",
            "41898282+github-actions[bot]@users.noreply.github.com",
        ],
        "Commit identity",
    )?;
    local_git(&root, &["add", "--", &relative], "Manifest staging")?;
    local_git(
        &root,
        &[
            "commit",
            "--only",
            "-m",
            &format!("chore: sync balena block version to {version}"),
            "--",
            &relative,
        ],
        "Manifest commit",
    )?;
    local_git(
        &root,
        &["push", "origin", &format!("HEAD:{branch}")],
        "Manifest publication",
    )?;
    Ok(0)
}

pub fn block_summary() -> Result<u8> {
    let keys = [
        "BLOCK_NAME",
        "FLEET",
        "VERSION",
        "BUILD_DATE",
        "COMMIT_SHA",
        "SOURCE",
        "CACHE_HIT",
        "RELEASE_ID",
        "MODE",
        "GENERATED_YML",
        "JOB_STATUS",
        "ARTIFACT_NAME",
        "BALENA_YML_PATH",
    ];
    let value = Value::Object(
        keys.iter()
            .map(|key| ((*key).into(), json!(env(key, ""))))
            .collect(),
    );
    let file = env("BALENA_YML_PATH", "");
    let present = if file.is_empty() {
        false
    } else {
        let root = root()?;
        match fs::canonicalize(root.join(file)) {
            Ok(path) if path.starts_with(&root) => path.is_file(),
            Ok(_) => return Err(deny("Manifest artifact path escapes the caller workspace")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(deny("Unable to assess manifest artifact presence")),
        }
    };
    summary(&policy::block_publication_summary(&value, present))?;
    Ok(0)
}

pub fn fleet_plan() -> Result<u8> {
    let value = policy::fleet_plan(
        &FleetPlanInput {
            targets: env("TARGETS", ""),
            target_filter: env("TARGET_FILTER", ""),
            block_name: env("BLOCK_NAME", ""),
            block_version: env("BLOCK_VERSION", ""),
            block_type: env("BLOCK_TYPE", ""),
            assets_repository_url: env("ASSETS_REPO_URL", ""),
            balena_yml_path: env("BALENA_YML_PATH", ""),
        },
        &env("BALENA_API_TOKEN", ""),
    )?;
    write_output("matrix", &value["matrix"].to_string())?;
    write_output("selected", &value["selected"].to_string())?;
    write_output("count", &value["count"].to_string())?;
    println!("Selected {} reviewed fleet target(s).", value["count"]);
    Ok(0)
}

pub fn fleet_templates() -> Result<u8> {
    let value = policy::fleet_templates(&FleetTemplateInput {
        name: env("TARGET_NAME", ""),
        fleet: env("TARGET_FLEET", ""),
        labels: env("TARGET_LABELS", ""),
        default_device_type: env("DEFAULT_DEVICE_TYPE", ""),
        supported_device_types: env("SUPPORTED_DEVICE_TYPES", ""),
        description: env("TARGET_DESCRIPTION", ""),
        post_provisioning: env("TARGET_POST_PROVISIONING", ""),
        description_template: env("DESCRIPTION_TEMPLATE", ""),
        post_provisioning_template: env("POST_PROVISIONING_TEMPLATE", ""),
    })?;
    for key in ["description", "post_provisioning"] {
        write_output(
            key,
            value[key]
                .as_str()
                .ok_or_else(|| deny("Invalid fleet template output"))?,
        )?;
    }
    Ok(0)
}

pub fn fleet_summary() -> Result<u8> {
    let value = Value::Object(
        [
            "NAME",
            "FLEET",
            "BLOCK_NAME",
            "BLOCK_VERSION",
            "DEFAULT_DEVICE_TYPE",
            "SUPPORTED_DEVICE_TYPES",
            "RELEASE_ID",
            "STATUS",
        ]
        .iter()
        .map(|key| ((*key).into(), json!(env(key, ""))))
        .collect(),
    );
    summary(&policy::fleet_publication_summary(&value))?;
    Ok(0)
}

struct NativeOpenWrt {
    read_api: http::Github,
    write_api: http::Github,
    raw: Client,
    proposal_token: String,
    run_url: Option<String>,
}

fn bounded_bytes(reader: impl Read, declared: Option<u64>, limit: u64) -> Result<Vec<u8>> {
    if declared.is_some_and(|size| size > limit) {
        return Err(deny("OpenWrt source download exceeded its byte budget"));
    }
    let mut value = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut value)
        .map_err(|_| deny("Unable to read bounded OpenWrt source bytes"))?;
    if value.len() as u64 > limit {
        return Err(deny("OpenWrt source download exceeded its byte budget"));
    }
    Ok(value)
}

impl NativeOpenWrt {
    fn new(read_token: &str, proposal_token: String, run_url: Option<String>) -> Result<Self> {
        let raw = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build()
            .map_err(|_| deny("OpenWrt download transport is unavailable"))?;
        Ok(Self {
            read_api: http::Github::new(read_token)?,
            write_api: http::Github::new(&proposal_token)?,
            raw,
            proposal_token,
            run_url,
        })
    }

    fn raw_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>> {
        let parsed = url::Url::parse(url).map_err(|_| deny("Invalid fixed download URL"))?;
        if parsed.scheme() != "https"
            || !["raw.githubusercontent.com", "codeload.github.com"]
                .contains(&parsed.host_str().unwrap_or(""))
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(deny(
                "OpenWrt downloads must remain on fixed unauthenticated HTTPS hosts",
            ));
        }
        let response = self
            .raw
            .get(parsed)
            .header(reqwest::header::USER_AGENT, "bos-automation")
            .send()
            .map_err(|_| deny("OpenWrt source download failed"))?;
        if !response.status().is_success() {
            return Err(deny(
                "OpenWrt source download was rejected or exceeded its byte budget",
            ));
        }
        let declared = response.content_length();
        bounded_bytes(response, declared, limit)
    }

    fn git_command(&self, directory: &Path, args: &[&str]) -> Command {
        let mut command = Command::new("git");
        command
            .arg("--no-pager")
            .args(args)
            .current_dir(directory)
            .env_clear();
        for key in ["PATH", "TMPDIR", "SYSTEMROOT", "LANG", "LC_ALL"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .env("HOME", directory)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ALLOW_PROTOCOL", "https")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader")
            .env(
                "GIT_CONFIG_VALUE_0",
                format!(
                    "AUTHORIZATION: basic {}",
                    STANDARD.encode(format!("x-access-token:{}", self.proposal_token))
                ),
            );
        command
    }

    fn git(&self, directory: &Path, args: &[&str], label: &str) -> Result<String> {
        let result = capture_sensitive(
            &mut self.git_command(directory, args),
            Duration::from_secs(180),
            None,
        )?;
        if !result.success {
            return Err(PolicyError(format!(
                "{label} failed or its publication outcome is unknown; inspect before retry"
            )));
        }
        Ok(result.stdout)
    }

    fn remote_head(&self, directory: &Path, branch: &str) -> Result<String> {
        let reference = format!("refs/heads/{branch}");
        let response = self.git(
            directory,
            &["ls-remote", "--heads", "origin", &reference],
            "Fork branch lookup",
        )?;
        if response.trim().is_empty() {
            return Ok(String::new());
        }
        let mut lines = response.lines();
        let fields: Vec<_> = lines
            .next()
            .ok_or_else(|| deny("Malformed fork branch identity"))?
            .split_whitespace()
            .collect();
        if lines.next().is_some()
            || fields.len() != 2
            || fields[1] != reference
            || fields[0].len() != 40
            || !fields[0].bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(deny("Fork branch lease could not be verified"));
        }
        Ok(fields[0].into())
    }
}

impl OpenWrtPort for NativeOpenWrt {
    fn releases(&mut self) -> Result<Vec<UpstreamRelease>> {
        let response = http::success(self.read_api.request(
            "GET",
            "/repos/wiedehopf/readsb/releases?per_page=50",
            None,
        )?)?;
        serde_json::from_value(response)
            .map_err(|_| deny("Upstream release metadata could not be assessed"))
    }

    fn current_makefile(&mut self, config: &OpenWrtConfig) -> Result<String> {
        let bytes = self.raw_bytes(
            &format!(
                "https://raw.githubusercontent.com/{}/{}/{}/{}",
                config.upstream_owner,
                config.upstream_repo,
                config.upstream_branch,
                policy::OPENWRT_PACKAGE_PATH
            ),
            1024 * 1024,
        )?;
        String::from_utf8(bytes).map_err(|_| deny("The upstream Makefile is not UTF-8"))
    }

    fn release_hash(&mut self, version: &str) -> Result<String> {
        let bytes = self.raw_bytes(
            &format!("https://codeload.github.com/wiedehopf/readsb/tar.gz/v{version}"),
            64 * 1024 * 1024,
        )?;
        if bytes.len() < 1024 {
            return Err(deny(
                "Release tarball is suspiciously small; refusing to hash",
            ));
        }
        Ok(Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    fn existing_pr(&mut self, config: &OpenWrtConfig, branch: &str) -> Result<Option<String>> {
        let value = http::success(self.write_api.request(
            "GET",
            &format!(
                "/repos/{}/{}/pulls?state=open&head={}&per_page=1",
                http::segment(&config.upstream_owner),
                http::segment(&config.upstream_repo),
                http::segment(&format!("{}:{branch}", config.fork_owner))
            ),
            None,
        )?)?;
        let entries = value
            .as_array()
            .ok_or_else(|| deny("Pull-request lookup was not a list"))?;
        entries
            .first()
            .map(|entry| {
                entry["html_url"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| deny("Existing pull-request identity is malformed"))
            })
            .transpose()
    }

    fn propose(&mut self, config: &OpenWrtConfig, progress: &OpenWrtProgress) -> Result<String> {
        let target = progress
            .target
            .as_deref()
            .ok_or_else(|| deny("No assessed target version"))?;
        let digest = progress
            .sha256
            .as_deref()
            .ok_or_else(|| deny("No assessed archive digest"))?;
        let work = tempfile::Builder::new()
            .prefix("bos-openwrt-proposal-")
            .tempdir()
            .map_err(|_| deny("Unable to allocate the private fork workspace"))?;
        self.git(
            work.path(),
            &[
                "clone",
                "--quiet",
                &format!(
                    "https://github.com/{}/{}.git",
                    config.fork_owner, config.fork_repo
                ),
                "packages",
            ],
            "Fork checkout",
        )?;
        let repo = fs::canonicalize(work.path().join("packages"))
            .map_err(|_| deny("Fork checkout is unavailable"))?;
        self.git(
            &repo,
            &["config", "user.name", "readsb-wiedehopf-bot"],
            "Bot identity",
        )?;
        self.git(
            &repo,
            &[
                "config",
                "user.email",
                "readsb-wiedehopf-bot@users.noreply.github.com",
            ],
            "Bot identity",
        )?;
        self.git(
            &repo,
            &[
                "remote",
                "add",
                "upstream",
                &format!(
                    "https://github.com/{}/{}.git",
                    config.upstream_owner, config.upstream_repo
                ),
            ],
            "Upstream remote",
        )?;
        self.git(
            &repo,
            &[
                "fetch",
                "--quiet",
                "--no-tags",
                "upstream",
                &config.upstream_branch,
            ],
            "Upstream fetch",
        )?;
        let base_lease = self.remote_head(&repo, &config.upstream_branch)?;
        self.git(
            &repo,
            &["checkout", "-B", &config.upstream_branch, "FETCH_HEAD"],
            "Fork base selection",
        )?;
        self.git(
            &repo,
            &[
                "push",
                &format!(
                    "--force-with-lease=refs/heads/{}:{base_lease}",
                    config.upstream_branch
                ),
                "origin",
                &format!("HEAD:refs/heads/{}", config.upstream_branch),
            ],
            "Fork base synchronization",
        )?;
        let file = contained_file(&repo, policy::OPENWRT_PACKAGE_PATH, 1024 * 1024)?;
        let original =
            fs::read_to_string(&file).map_err(|_| deny("Unable to read the synced package"))?;
        let current = policy::current_openwrt_version(&original)?;
        if progress.current.as_deref() != Some(current.as_str()) {
            eprintln!(
                "::warning::Upstream package version changed since the initial read; synced contents were revalidated."
            );
        }
        let updated = policy::rewrite_openwrt_makefile(&original, target, digest)?;
        if original == updated {
            return Err(deny(
                "No safe package change remains after fork synchronization; re-read before retry",
            ));
        }
        atomic_write(&file, &updated)?;
        let changed = self.git(
            &repo,
            &["status", "--porcelain", "-z"],
            "Changed-file guard",
        )?;
        let paths: Vec<_> = changed
            .split('\0')
            .filter(|value| !value.is_empty())
            .collect();
        if paths.len() != 1 || paths[0].get(3..) != Some(policy::OPENWRT_PACKAGE_PATH) {
            return Err(deny(
                "The proposal changed files outside the fixed package path",
            ));
        }
        let diff = self.git(
            &repo,
            &["diff", "--unified=0", "--", policy::OPENWRT_PACKAGE_PATH],
            "Package diff guard",
        )?;
        if diff.lines().any(|line| {
            (line.starts_with('+') || line.starts_with('-'))
                && !line.starts_with("+++")
                && !line.starts_with("---")
                && !["PKG_VERSION:=", "PKG_RELEASE:=", "PKG_HASH:="]
                    .iter()
                    .any(|prefix| line.get(1..).is_some_and(|value| value.starts_with(prefix)))
        }) {
            return Err(deny(
                "The proposal diff exceeds the three allowed package fields",
            ));
        }
        let branch = format!("{}{target}", policy::OPENWRT_BRANCH_PREFIX);
        let lease = self.remote_head(&repo, &branch)?;
        self.git(
            &repo,
            &["checkout", "-B", &branch],
            "Proposal branch selection",
        )?;
        self.git(
            &repo,
            &["add", "--", policy::OPENWRT_PACKAGE_PATH],
            "Package staging",
        )?;
        self.git(
            &repo,
            &[
                "commit",
                "--only",
                "-m",
                &format!("{}: update to {target}", policy::OPENWRT_PACKAGE),
                "--",
                policy::OPENWRT_PACKAGE_PATH,
            ],
            "Package commit",
        )?;
        self.git(
            &repo,
            &[
                "push",
                &format!("--force-with-lease=refs/heads/{branch}:{lease}"),
                "origin",
                &format!("HEAD:refs/heads/{branch}"),
            ],
            "Proposal branch publication",
        )?;
        let body = format!(
            "Automated bump of `{}` to upstream version `{target}`.\n\n\
             - Upstream release: https://github.com/wiedehopf/readsb/releases/tag/v{target}\n\
             - `PKG_VERSION`: `{}` -> `{target}`\n\
             - `PKG_HASH` (sha256 of `v{target}.tar.gz`): `{digest}`\n\
             - `PKG_RELEASE` reset to `1` because `PKG_VERSION` changed.\n\n\
             Only `{}` was modified. `PKG_MAINTAINER`, `PKG_SOURCE`, \
             `PKG_SOURCE_URL` and every other field were left untouched.\n\n\
             Generated by {}. Auto-merge is intentionally disabled; a human OpenWrt maintainer must review.\n",
            policy::OPENWRT_PACKAGE,
            progress.current.as_deref().unwrap_or("Not Assessed"),
            policy::OPENWRT_PACKAGE_PATH,
            self.run_url
                .as_deref()
                .unwrap_or("an explicitly configured workflow run (reference not assessed)")
        );
        let response = self.write_api.request(
            "POST",
            &format!(
                "/repos/{}/{}/pulls",
                http::segment(&config.upstream_owner),
                http::segment(&config.upstream_repo)
            ),
            Some(&json!({
                "base": config.upstream_branch,
                "head": format!("{}:{branch}", config.fork_owner),
                "title": format!("{}: update to {target}", policy::OPENWRT_PACKAGE),
                "body": body
            })),
        )?;
        if response.status != 201 {
            return Err(deny(
                "Pull-request publication failed or is unknown; inspect the version head before retry",
            ));
        }
        response.body["html_url"]
            .as_str()
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                deny("Pull-request outcome is unknown; no verified URL was acknowledged")
            })
    }
}

pub fn openwrt_bump() -> Result<u8> {
    let config = OpenWrtConfig {
        upstream_owner: env("UPSTREAM_OWNER", "openwrt"),
        upstream_repo: env("UPSTREAM_REPO", "packages"),
        upstream_branch: env("UPSTREAM_BRANCH", "master"),
        fork_owner: env("FORK_OWNER", ""),
        fork_repo: env("FORK_REPO", "packages"),
        package_path: env("PKG_PATH", policy::OPENWRT_PACKAGE_PATH),
    };
    let request = OpenWrtRequest {
        input_version: env("INPUT_VERSION", ""),
        dispatch_version: env("DISPATCH_VERSION", ""),
        source_repository: env("GITHUB_REPOSITORY", ""),
    };
    let token = env("OPENWRT_PR_TOKEN", "");
    let mut progress = OpenWrtProgress::default();
    let result =
        policy::openwrt_preflight(&config, &token, &request.source_repository).and_then(|()| {
            let run_url = match (env("GITHUB_RUN_ID", ""), request.source_repository.as_str()) {
                (run, repo)
                    if !run.is_empty()
                        && run.bytes().all(|c| c.is_ascii_digit())
                        && repo.split('/').count() == 2 =>
                {
                    Some(format!("https://github.com/{repo}/actions/runs/{run}"))
                }
                _ => None,
            };
            let mut port = NativeOpenWrt::new(&env("GH_TOKEN", ""), token.clone(), run_url)?;
            policy::run_openwrt(&config, &request, &token, &mut port, &mut progress)
        });
    let reported = summary(&policy::openwrt_summary(&config, &progress));
    match (result, reported) {
        (Err(error), Err(_)) => {
            tracing::error!("OpenWrt workflow summary publication also failed");
            Err(error)
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_and_unannounced_downloads_obey_the_exact_byte_limit() {
        assert_eq!(bounded_bytes(&b"1234"[..], Some(4), 4).unwrap(), b"1234");
        assert!(bounded_bytes(&b"1234"[..], Some(5), 4).is_err());
        assert!(bounded_bytes(&b"12345"[..], None, 4).is_err());
    }

    #[test]
    fn fork_auth_is_only_a_private_child_environment_not_a_url_or_argument() {
        let token = "offline-only-proposal-token";
        let port = NativeOpenWrt::new("", token.into(), None).unwrap();
        let command = port.git_command(
            Path::new("/tmp"),
            &["clone", "https://github.com/bot/packages.git"],
        );
        let arguments = command
            .get_args()
            .map(|value| value.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!arguments.contains(token));
        assert!(!arguments.contains("x-access-token:"));
        let environment: std::collections::BTreeMap<_, _> = command.get_envs().collect();
        assert_eq!(
            environment
                .get(std::ffi::OsStr::new("GIT_CONFIG_KEY_0"))
                .copied()
                .flatten(),
            Some(std::ffi::OsStr::new("http.https://github.com/.extraheader"))
        );
        assert!(!environment.contains_key(std::ffi::OsStr::new("GH_TOKEN")));
        assert!(!environment.contains_key(std::ffi::OsStr::new("OPENWRT_PR_TOKEN")));
    }

    #[test]
    fn contained_manifest_updates_preserve_other_files_and_refuse_escape() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::write(root.join("balena.yml"), "version: 1.0\nname: receiver\n").unwrap();
        fs::write(root.join("other"), "untouched\n").unwrap();
        let path = contained_file(&root, "balena.yml", 128).unwrap();
        atomic_write(&path, "version: 2.0\nname: receiver\n").unwrap();
        assert_eq!(
            fs::read_to_string(root.join("other")).unwrap(),
            "untouched\n"
        );
        assert!(contained_file(&root, "balena.yml", 1).is_err());
        assert!(contained_file(&root, "../outside", 128).is_err());
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("manifest"), "version: outside\n").unwrap();
            std::os::unix::fs::symlink(outside.path().join("manifest"), root.join("escape"))
                .unwrap();
            assert!(contained_file(&root, "escape", 128).is_err());
        }
    }
}
