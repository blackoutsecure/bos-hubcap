use crate::{capture, capture_merged, env, http::Github, output};
use automation_application::{
    CommandOutput, JsonHttp, Result,
    balena_publication::{self as policy, Publisher},
};
use automation_domain::PolicyError;
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
fn raw(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
fn version() -> String {
    raw("BALENA_CLI_VERSION", "v24.1.4")
}
fn root() -> crate::error::Result<PathBuf> {
    let root = PathBuf::from(env("RUNNER_TEMP", ""));
    if !root.is_absolute() {
        crate::error::bail!("Balena installation requires an absolute job-temporary root");
    }
    Ok(root)
}
pub fn preflight() -> crate::error::Result<u8> {
    policy::preflight(
        &raw("BALENA_TOKEN", ""),
        &raw("FLEET", ""),
        &raw("SOURCE", "."),
        &raw("BALENA_URL", "balena-cloud.com"),
        &version(),
        [
            &raw("CACHE", "true"),
            &raw("LAYER_CACHE", "true"),
            &raw("DEBUG", "false"),
            &raw("FINALIZE", "true"),
        ],
    )?;
    println!("Balena preflight passed.");
    Ok(0)
}
fn scrubbed(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "SYSTEMROOT",
        "CI",
        "LANG",
        "LC_ALL",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}
pub fn install() -> crate::error::Result<u8> {
    let version = version();
    let asset = policy::asset(&version, std::env::consts::OS, std::env::consts::ARCH)?;
    let response = Github::new("")?.request(
        "GET",
        &format!(
            "/repos/balena-io/balena-cli/releases/tags/{}",
            crate::http::segment(&version)
        ),
        None,
    )?;
    if response.status != 200 {
        crate::error::bail!(
            "Balena release digest lookup Not Assessed (HTTP {}); refusing unverified installation",
            response.status
        );
    }
    let expected = policy::asset_digest(&response.body, &asset)?;
    let root = root()?;
    std::fs::create_dir_all(&root)?;
    let target = root.join(format!("balena-cli-{version}"));
    let stage = tempfile::Builder::new()
        .prefix("balena-install-")
        .tempdir_in(&root)?;
    let archive = stage.path().join("balena-cli.tar.gz");
    let cached = target.join("balena-cli.tar.gz");
    if cached.is_file() && !std::fs::symlink_metadata(&cached)?.file_type().is_symlink() {
        if std::fs::metadata(&cached)?.len() > 256 * 1024 * 1024 {
            crate::error::bail!("Cached Balena archive exceeds 256 MiB budget");
        }
        std::fs::copy(&cached, &archive)?;
    } else {
        crate::http::download_release_asset(
            &format!("https://github.com/balena-io/balena-cli/releases/download/{version}/{asset}"),
            &archive,
        )?;
    }
    if crate::sha256_file(&archive)? != expected {
        crate::error::bail!("Balena executable archive SHA-256 mismatch; refusing extraction");
    }
    let listing = capture(
        scrubbed("tar").args(["-tzf"]).arg(&archive),
        "Pinned Balena archive inventory",
        Duration::from_secs(60),
        None,
    )?;
    if !listing.success
        || listing.stdout.lines().any(|name| {
            name.is_empty()
                || Path::new(name).components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir
                            | std::path::Component::RootDir
                            | std::path::Component::Prefix(_)
                    )
                })
        })
    {
        crate::error::bail!("Pinned Balena archive inventory failed or contains escaping paths");
    }
    // Fixed platform archive tool, operating only on the authenticated upstream
    // asset in a fresh job-temp directory; never a caller-provided archive.
    let extract = capture(
        scrubbed("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(stage.path()),
        "Pinned Balena archive extraction",
        Duration::from_secs(120),
        None,
    )?;
    if !extract.success {
        crate::error::bail!("Pinned Balena archive extraction failed");
    }
    checked_binary(&stage.path().join("balena/bin/balena"), stage.path())?;
    let old = tempfile::Builder::new()
        .prefix("balena-replaced-")
        .tempdir_in(&root)?;
    if target.exists() || target.is_symlink() {
        std::fs::rename(&target, old.path().join("old"))?;
    }
    std::fs::rename(stage.path(), &target)?;
    // Keep the verified archive in the version/OS/arch cache. Every restoration
    // rechecks the provider digest and extracts a clean executable tree.
    println!("Installed verified pinned Balena CLI.");
    Ok(0)
}
fn checked_binary(path: &Path, root: &Path) -> crate::error::Result<PathBuf> {
    let path = std::fs::canonicalize(path)?;
    let root = std::fs::canonicalize(root)?;
    if !path.starts_with(root) || !path.is_file() {
        crate::error::bail!("Balena executable escapes the verified installation");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(&path)?.permissions().mode() & 0o111 == 0 {
            crate::error::bail!("Pinned Balena executable is not executable");
        }
    }
    Ok(path)
}
pub fn resolve() -> crate::error::Result<u8> {
    let version = version();
    policy::asset(&version, std::env::consts::OS, std::env::consts::ARCH)?;
    let root = root()?.join(format!("balena-cli-{version}"));
    let binary = checked_binary(&root.join("balena/bin/balena"), &root)?;
    let path = binary
        .parent()
        .unwrap()
        .to_str()
        .ok_or_else(|| crate::error::message!("Invalid Balena executable directory"))?;
    if path.contains(['\r', '\n']) {
        crate::error::bail!("Invalid Balena path framing");
    }
    let github_path = env("GITHUB_PATH", "");
    if github_path.is_empty() {
        crate::error::bail!("GITHUB_PATH is required");
    }
    crate::append(&github_path, &format!("{path}\n"))?;
    output("balena_bin", path, None)?;
    Ok(0)
}
fn binary() -> crate::error::Result<PathBuf> {
    let dir = PathBuf::from(raw("BALENA_BIN", ""));
    if !dir.is_absolute() {
        crate::error::bail!("Explicit resolved Balena executable directory is required");
    }
    checked_binary(&dir.join("balena"), &dir)
}
fn cli(args: &[String], timeout: Duration) -> crate::error::Result<CommandOutput> {
    let binary = binary()?;
    let search = std::env::join_paths(std::iter::once(binary.parent().unwrap().to_owned()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))?;
    let mut command = scrubbed(binary);
    command.args(args).env("PATH", search).env(
        "BALENARC_BALENA_URL",
        raw("BALENARC_BALENA_URL", "balena-cloud.com"),
    );
    Ok(capture_merged(
        &mut command,
        "Pinned Balena CLI",
        timeout,
        8 * 1024 * 1024,
    )?)
}
pub fn login() -> crate::error::Result<u8> {
    let token = raw("BALENA_TOKEN", "");
    if token.is_empty() || token.contains(['\r', '\n', '\t']) {
        crate::error::bail!("Balena token must be nonempty and single-line");
    }
    let response = cli(
        &["login".into(), "--token".into(), token],
        Duration::from_secs(45),
    )?;
    if !response.success {
        crate::error::bail!("Balena CLI login failed; no publication attempted");
    }
    if !cli(&["whoami".into()], Duration::from_secs(45))?.success {
        crate::error::bail!("Balena CLI did not confirm the authenticated operator");
    }
    println!("Balena login confirmed.");
    Ok(0)
}
struct Live {
    http: Github,
    token: String,
}
impl Publisher for Live {
    fn cached(&self, fleet: &str, sha: &str) -> Result<Option<serde_json::Value>> {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("$filter", &policy::cache_query(fleet, sha)?)
            .append_pair("$select", "id,is_final")
            .append_pair("$top", "1")
            .append_pair("$orderby", "created_at desc");
        let response =
            self.http
                .request("GET", &format!("/v7/release?{}", query.finish()), None)?;
        if response.status != 200 {
            return Err(PolicyError("Balena cache read rejected".into()));
        }
        Ok(response.body["d"]
            .as_array()
            .ok_or_else(|| PolicyError("Malformed Balena cache response".into()))?
            .first()
            .cloned())
    }
    fn command(&self, args: &[String]) -> Result<CommandOutput> {
        let result = cli(args, Duration::from_secs(600)).map_err(|_| {
            PolicyError(
                "Balena publication failed or outcome is unknown; inspect before retry".into(),
            )
        })?;
        let log = automation_application::report::redact(&result.stdout, "***")
            .replace(&self.token, "***");
        if !log.trim().is_empty() {
            println!("{}", automation_application::report::annotation(&log));
        }
        Ok(result)
    }
    fn note(&self, message: &str) {
        eprintln!(
            "::warning::{}",
            automation_application::report::annotation(message)
        );
    }
}
pub fn publish() -> crate::error::Result<u8> {
    let host = raw("BALENARC_BALENA_URL", "balena-cloud.com");
    let token = raw("BALENA_TOKEN", "");
    policy::preflight(
        &token,
        &raw("FLEET", ""),
        &raw("SOURCE", "."),
        &host,
        "v24.1.4",
        [
            &raw("CACHE", "true"),
            &raw("LAYER_CACHE", "true"),
            &raw("DEBUG_FLAG", "false"),
            &raw("FINALIZE", "true"),
        ],
    )?;
    let root = std::fs::canonicalize(env("GITHUB_WORKSPACE", "."))?;
    let source = std::fs::canonicalize(root.join(raw("SOURCE", ".")))?;
    if !source.is_dir() || !source.starts_with(&root) {
        crate::error::bail!("Balena source escapes the workspace");
    }
    let port = Live {
        http: Github::balena(&host, &token)?,
        token,
    };
    let result = policy::publish(
        &port,
        &policy::Options {
            fleet: raw("FLEET", ""),
            source: source.to_string_lossy().into(),
            sha: raw("COMMIT_SHA", ""),
            cache: policy_bool("CACHE", true)?,
            layer_cache: policy_bool("LAYER_CACHE", true)?,
            debug: policy_bool("DEBUG_FLAG", false)?,
            finalize: policy_bool("FINALIZE", true)?,
        },
    )?;
    output("release_id", &result.release_id, None)?;
    output("cache_hit", &result.cache_hit.to_string(), None)?;
    Ok(result.exit_code)
}
fn policy_bool(name: &str, default: bool) -> crate::error::Result<bool> {
    Ok(automation_application::delivery_files::boolean(&raw(
        name,
        if default { "true" } else { "false" },
    ))?)
}
pub fn logout() -> crate::error::Result<u8> {
    // No PATH fallback: cleanup must not log out an unrelated installed client
    // when an earlier download or resolve stage failed.
    if binary().is_ok() {
        let _ = cli(&["logout".into()], Duration::from_secs(45));
    }
    Ok(0)
}
