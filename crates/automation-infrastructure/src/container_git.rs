use crate::{capture_merged, env, output};
use automation_application::{
    Command, CommandOutput, CommandRunner, JsonHttp, Result, container_publication as image,
    git_publication as git, nginx_validation as nginx, scanner_admission as scout,
};
use automation_domain::PolicyError;
use std::{
    path::{Path, PathBuf},
    process::Command as Process,
    time::Duration,
};
fn raw(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
pub struct Tools(pub PathBuf);
impl CommandRunner for Tools {
    fn run(&self, command: &Command, _: &str) -> Result<CommandOutput> {
        let Command::Argv(args) = command else {
            return Err(PolicyError(
                "Only fixed external-tool argv is allowed".into(),
            ));
        };
        let (program, args) = args
            .split_first()
            .ok_or_else(|| PolicyError("Empty external-tool argv".into()))?;
        if !["git", "docker", "tar"].contains(&program.as_str()) {
            return Err(PolicyError("External tool is not allowlisted".into()));
        }
        let mut process = Process::new(program);
        process.args(args).current_dir(&self.0).env_clear();
        for key in [
            "PATH",
            "HOME",
            "TMPDIR",
            "SYSTEMROOT",
            "CI",
            "LANG",
            "LC_ALL",
            "SSH_AUTH_SOCK",
            "GIT_ASKPASS",
            "DOCKER_CONFIG",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH",
        ] {
            if let Some(value) = std::env::var_os(key) {
                process.env(key, value);
            }
        }
        capture_merged(
            &mut process,
            "Fixed external tool",
            Duration::from_secs(600),
            8 * 1024 * 1024,
        )
    }
}
impl image::RetryClock for Tools {
    fn wait(&self, seconds: u64) -> Result<()> {
        std::thread::sleep(Duration::from_secs(seconds));
        Ok(())
    }
}
fn tool() -> crate::error::Result<Tools> {
    Ok(Tools(std::env::current_dir()?))
}
fn args(values: &[&str]) -> Command {
    Command::Argv(values.iter().map(|s| (*s).into()).collect())
}
fn log(value: &str) {
    let mut value = automation_application::report::redact(value, "***");
    for (name, secret) in std::env::vars() {
        if !secret.is_empty()
            && ["TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY", "API_KEY"]
                .iter()
                .any(|k| name.to_ascii_uppercase().contains(k))
        {
            value = value.replace(&secret, "***");
        }
    }
    if !value.trim().is_empty() {
        println!("{}", automation_application::report::annotation(&value));
    }
}
pub fn git_publish() -> crate::error::Result<u8> {
    let options = git::options(
        &raw("FILES", ""),
        &raw("MESSAGE", ""),
        &raw("GIT_USER_NAME", "github-actions[bot]"),
        &raw(
            "GIT_USER_EMAIL",
            "41898282+github-actions[bot]@users.noreply.github.com",
        ),
        &raw("PUSH_RETRIES", "3"),
        &raw("BRANCH_INPUT", ""),
        &raw("GITHUB_REF_NAME", ""),
        &raw("DRY_RUN", "false"),
    )?;
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    for selected in &options.files {
        let path = root.join(selected);
        // A missing selected path can be an intentional tracked deletion.
        // Existing paths, including symlinks, may never escape the checkout.
        if path.exists() && !std::fs::canonicalize(path)?.starts_with(&root) {
            crate::error::bail!("Selected Git path escapes the checkout");
        }
    }
    let result = git::publish(&tool()?, &options)?;
    output("committed", &result.committed.to_string(), None)?;
    output("commit_sha", &result.sha, None)?;
    println!(
        "{}",
        if result.committed {
            "Commit and non-force push acknowledged."
        } else {
            "No commit created (clean or dry-run)."
        }
    );
    Ok(0)
}
fn digest_names(root: &Path, depth: u8, result: &mut Vec<String>) -> crate::error::Result<()> {
    if depth > 64 {
        crate::error::bail!("Digest inventory exceeds depth budget");
    }
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            digest_names(&entry.path(), depth + 1, result)?;
        }
        if kind.is_file() {
            result.push(
                entry
                    .file_name()
                    .to_str()
                    .ok_or_else(|| crate::error::message!("Invalid digest filename"))?
                    .into(),
            );
        }
        if result.len() > 1024 {
            crate::error::bail!("Digest inventory exceeds 1024-file budget");
        }
    }
    Ok(())
}
pub fn manifest() -> crate::error::Result<u8> {
    let mut digests = Vec::new();
    digest_names(Path::new(&raw("DIGESTS_DIR", "")), 0, &mut digests)?;
    digests.sort();
    let options = image::options(
        &raw("IMAGE_REF", ""),
        &raw("VERSION_TAG", ""),
        &raw("TAG_LATEST", "true"),
        &raw("EXTRA_TAGS", ""),
        &raw("MAX_ATTEMPTS", "3"),
        &raw("RETRY_DELAY", "15"),
        &raw("INSPECT_AFTER_PUSH", "true"),
        digests,
    )?;
    let result = image::publish(&tool()?, &options)?;
    if result.warning {
        eprintln!(
            "::warning title=docker-multiarch-manifest::Publication acknowledged, but digest/size metrics are Not Assessed; outputs are empty, not fabricated zero."
        );
    }
    output("applied_tags", &options.tags.join("\n"), Some("__EOF__"))?;
    output("digest_count", &options.digests.len().to_string(), None)?;
    output("index_digest", &result.metrics.digest, None)?;
    output(
        "total_compressed_size_bytes",
        &result
            .metrics
            .total
            .map_or_else(String::new, |v| v.to_string()),
        None,
    )?;
    let rows = result
        .metrics
        .rows
        .iter()
        .map(|(arch, bytes, digest)| format!("{arch}\t{bytes}\t{digest}"))
        .collect::<Vec<_>>()
        .join("\n");
    output("per_arch_sizes", &rows, Some("__EOF_PAS__"))?;
    Ok(0)
}
pub fn scout_enroll_preflight() -> crate::error::Result<u8> {
    scout::credentials(
        &raw("REPOSITORY", ""),
        &raw("USERNAME", ""),
        &raw("PASSWORD", ""),
    )?;
    for key in ["SKIP_LOGIN", "SUMMARY"] {
        automation_application::delivery_files::boolean(&raw(
            key,
            if key == "SUMMARY" { "true" } else { "false" },
        ))?;
    }
    scout::bounded_integer(&raw("MAX_ATTEMPTS", "5"), 1, 10)?;
    scout::bounded_integer(&raw("RETRY_DELAY", "10"), 1, 300)?;
    Ok(0)
}
pub fn scout_enroll() -> crate::error::Result<u8> {
    let state = scout::enroll(
        &tool()?,
        &raw("REPOSITORY", ""),
        scout::bounded_integer(&raw("MAX_ATTEMPTS", "5"), 1, 10)?,
        scout::bounded_integer(&raw("RETRY_DELAY", "10"), 1, 300)?,
    )?;
    output("state", state, None)?;
    println!("Docker Scout repository {state}.");
    Ok(0)
}
pub fn scout_summary() -> crate::error::Result<u8> {
    let path = raw("GITHUB_STEP_SUMMARY", "");
    if path.is_empty() {
        crate::error::bail!("GITHUB_STEP_SUMMARY is required");
    }
    crate::append(
        &path,
        &scout::enrollment_summary(
            &raw("REPOSITORY", ""),
            &raw("STATE", ""),
            &raw("ENROLL_OUTCOME", ""),
        ),
    )?;
    Ok(0)
}
pub fn scout_scan_preflight() -> crate::error::Result<u8> {
    // Explicit mapping avoids including unrelated environment values/credentials
    // in the application policy object or any diagnostic.
    let mut values = serde_json::Map::new();
    for key in [
        "DOCKERHUB_USERNAME",
        "DOCKERHUB_TOKEN",
        "COMMAND",
        "TO",
        "TO_ENV",
        "TO_LATEST",
        "ORGANIZATION",
        "ENVIRONMENT",
        "PLATFORM",
        "SEVERITIES",
        "EXIT_ON",
        "ONLY_FIXED",
        "ONLY_UNFIXED",
        "ONLY_CISA_KEV",
        "IGNORE_BASE",
        "IGNORE_UNCHANGED",
        "EXIT_CODE",
        "SARIF_UPLOAD",
        "SUMMARY",
        "WRITE_COMMENT",
        "KEEP_PREVIOUS_COMMENTS",
        "SKIP_LOGIN",
        "SARIF_FILE",
        "SARIF_CATEGORY",
        "REGISTRY_USERNAME",
        "REGISTRY_PASSWORD",
        "REGISTRY",
    ] {
        if let Ok(value) = std::env::var(key) {
            values.insert(key.into(), value.into());
        }
    }
    scout::scan_preflight(&values.into())?;
    println!("Scout scan preflight passed; no scan assessment is implied.");
    Ok(0)
}
pub fn scout_sarif() -> crate::error::Result<u8> {
    let relative = raw("SARIF_FILE", "");
    if relative.is_empty() || relative.starts_with('/') || relative.contains("..") {
        crate::error::bail!("SARIF path must stay repository-relative");
    }
    let path = Path::new(&relative);
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    let present = if path.exists() {
        std::fs::canonicalize(path)?.starts_with(&root)
            && path.is_file()
            && std::fs::metadata(path)?.len() > 0
    } else {
        false
    };
    output("exists", &present.to_string(), None)?;
    if !present {
        eprintln!(
            "::warning::Requested SARIF file was not produced; code-scanning upload remains skipped, not assessed clean."
        );
    }
    Ok(0)
}
pub fn scout_install() -> crate::error::Result<u8> {
    let tools = tool()?;
    if tools
        .run(
            &args(&["docker", "scout", "version"]),
            "Existing Scout plugin",
        )?
        .success
    {
        println!("Existing caller-prepared Scout plugin retained.");
        return Ok(0);
    }
    let (asset, digest) = scout::plugin_asset(std::env::consts::OS, std::env::consts::ARCH)?;
    let stage = tempfile::Builder::new()
        .prefix("bos-scout-cli-")
        .tempdir()?;
    let archive = stage.path().join("scout.tar.gz");
    crate::http::download_release_asset(
        &format!("https://github.com/docker/scout-cli/releases/download/v1.29.0/{asset}"),
        &archive,
    )?;
    if crate::sha256_file(&archive)? != digest {
        crate::error::bail!("Pinned Scout CLI archive SHA-256 mismatch");
    }
    let result = Tools(stage.path().into()).run(
        &Command::Argv(vec![
            "tar".into(),
            "-xzf".into(),
            archive.to_string_lossy().into(),
            "-C".into(),
            stage.path().to_string_lossy().into(),
            "docker-scout".into(),
        ]),
        "Pinned Scout extraction",
    )?;
    if !result.success {
        crate::error::bail!("Pinned Scout CLI extraction failed");
    }
    let binary = stage.path().join("docker-scout");
    if binary.is_symlink() || !binary.is_file() {
        crate::error::bail!("Pinned Scout CLI asset layout changed");
    }
    let directory = PathBuf::from(env(
        "DOCKER_CONFIG",
        &format!("{}/.docker", env("HOME", "")),
    ))
    .join("cli-plugins");
    std::fs::create_dir_all(&directory)?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    std::io::copy(&mut std::fs::File::open(binary)?, file.as_file_mut())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    file.persist(directory.join("docker-scout"))?;
    if !tools
        .run(
            &args(&["docker", "scout", "version"]),
            "Pinned Scout plugin",
        )?
        .success
    {
        crate::error::bail!("Pinned Scout plugin did not start");
    }
    Ok(0)
}
pub fn scout_prefetch() -> crate::error::Result<u8> {
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        _ => {
            eprintln!(
                "::warning::Unsupported prefetch OS; retaining fixed vendor action downloader."
            );
            return Ok(0);
        }
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => {
            eprintln!(
                "::warning::Unsupported prefetch architecture; retaining fixed vendor action downloader."
            );
            return Ok(0);
        }
    };
    if raw("SCOUT_VERSION", "v1.20.4") != "v1.20.4"
        || raw(
            "SCOUT_ACTION_SHA",
            "bacf462e8d090c09660de30a6ccc718035f961e3",
        ) != "bacf462e8d090c09660de30a6ccc718035f961e3"
    {
        crate::error::bail!("Scout prefetch pin differs from the frozen vendor action binding");
    }
    let workspace = PathBuf::from(raw("RUNNER_WORKSPACE", ""));
    let Some(parent) = workspace.parent().filter(|_| workspace.is_absolute()) else {
        eprintln!(
            "::warning::No runner action checkout context; retaining fixed vendor downloader."
        );
        return Ok(0);
    };
    let directory =
        parent.join("_actions/docker/scout-action/bacf462e8d090c09660de30a6ccc718035f961e3/dist");
    if !directory.parent().unwrap().is_dir() {
        eprintln!("::warning::Fixed Scout action checkout absent; retaining vendor downloader.");
        return Ok(0);
    }
    let name = format!("docker-scout-action_{os}_{arch}");
    let target = directory.join(&name);
    if target.is_file() && std::fs::metadata(&target)?.len() > 0 {
        return Ok(0);
    }
    let result = (|| -> crate::error::Result<()> {
        let response = crate::http::Github::new("")?.request(
            "GET",
            "/repos/docker/scout-action/releases/tags/v1.20.4",
            None,
        )?;
        if response.status != 200 {
            crate::error::bail!("Scout prefetch digest unavailable");
        }
        let digest =
            automation_application::balena_publication::asset_digest(&response.body, &name)?;
        std::fs::create_dir_all(&directory)?;
        let mut stage = tempfile::NamedTempFile::new_in(&directory)?;
        crate::http::download_release_asset(
            &format!("https://github.com/docker/scout-action/releases/download/v1.20.4/{name}"),
            stage.path(),
        )?;
        if crate::sha256_file(stage.path())? != digest {
            crate::error::bail!("Scout prefetch digest mismatch");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            stage
                .as_file_mut()
                .set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }
        stage.persist(target)?;
        Ok(())
    })();
    if result.is_err() {
        eprintln!(
            "::warning::Verified Scout binary prefetch unavailable; retaining the fixed vendor action downloader. This is not a scan success."
        );
    }
    Ok(0)
}
pub fn nginx_validate() -> crate::error::Result<u8> {
    let config = raw("CONFIG_PATH", "root/etc/nginx/nginx.conf");
    let templates = raw("TEMPLATES_PATH", "root/etc/nginx/http.d");
    let target = raw("TEMPLATES_TARGET_DIR", "/run/nginx/http.d");
    let image = raw("NGINX_IMAGE", "docker.io/library/nginx:1.27-alpine");
    nginx::paths(&config, &templates, &target, &image)?;
    let vars = nginx::variables(&raw("TEMPLATE_VARS", ""))?;
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    let config = std::fs::canonicalize(config)?;
    if !config.is_file() || !config.starts_with(&root) {
        crate::error::bail!("Nginx configuration escapes the checkout");
    }
    let rendered = tempfile::Builder::new()
        .prefix("bos-nginx-render-")
        .tempdir()?;
    let mut count = 0;
    if !templates.is_empty() && Path::new(&templates).is_dir() {
        let source = std::fs::canonicalize(&templates)?;
        if !source.starts_with(&root) {
            crate::error::bail!("Nginx templates escape the checkout");
        }
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().and_then(|s| s.strip_suffix(".conf.template")) else {
                continue;
            };
            if entry.file_type()?.is_symlink() {
                crate::error::bail!("Nginx template symlinks are not allowed");
            }
            if !entry.file_type()?.is_file() {
                continue;
            }
            let source = std::fs::read_to_string(entry.path())?;
            std::fs::write(
                rendered.path().join(format!("{name}.conf")),
                nginx::render(&source, &vars),
            )?;
            count += 1;
        }
    }
    let mut command = vec![
        "docker".into(),
        "run".into(),
        "--rm".into(),
        "--entrypoint".into(),
        "sh".into(),
        "-v".into(),
        format!("{}:/etc/nginx/nginx.conf:ro", config.to_string_lossy()),
    ];
    if count > 0 {
        command.extend([
            "-v".into(),
            format!("{}:{target}:ro", rendered.path().to_string_lossy()),
        ]);
    }
    // Fixed platform preparation, not policy or a template-processing loop.
    command.extend([image,"-c".into(),"set -eu; mkdir -p /run/nginx /tmp/nginx-client-body /tmp/nginx-proxy-temp /tmp/nginx-fastcgi-temp /tmp/nginx-uwsgi-temp /tmp/nginx-scgi-temp \"$1\"; exec nginx -t -c /etc/nginx/nginx.conf".into(),"--".into(),target]);
    let result = tool()?.run(&Command::Argv(command), "Nginx validator")?;
    let mut text = result.stdout;
    for (_, value) in &vars {
        if !value.is_empty() {
            text = text.replace(value, "***");
        }
    }
    log(&text);
    output("validated", &result.success.to_string(), None)?;
    if !result.success {
        crate::error::bail!("Nginx validator rejected the configuration; validated=false");
    }
    Ok(0)
}
