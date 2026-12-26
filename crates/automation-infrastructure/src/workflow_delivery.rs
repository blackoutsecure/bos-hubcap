use crate::{
    Workspace, capture, env, http,
    workflow_platform::{atomic_write, env_values, root, summary, write_output},
};
use automation_application::{
    Command as ValidationCommand, CommandRunner, Result, container_publication, delivery_files,
    provider_release, release_metadata,
    workflow_delivery::{self as policy, AiBindingInput},
};
use automation_domain::PolicyError;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

fn deny(message: &str) -> PolicyError {
    PolicyError(message.into())
}

pub fn docker_namespace() -> Result<u8> {
    let (namespace, deprecated) =
        policy::docker_namespace(&env("INPUT_NS", ""), &env("SECRET_NS", ""))?;
    if deprecated {
        eprintln!(
            "::warning::secrets.DOCKERHUB_NAMESPACE is deprecated; use the existing public namespace input/variable to avoid output masking."
        );
    }
    write_output("value", &namespace)?;
    Ok(0)
}

pub fn docker_image() -> Result<u8> {
    write_output(
        "ref",
        &policy::docker_image(
            &env("REGISTRY", ""),
            &env("NAMESPACE", ""),
            &env("IMAGE_NAME", ""),
        )?,
    )?;
    Ok(0)
}

pub fn docker_preflight() -> Result<u8> {
    policy::docker_preflight(
        &env_values(&[
            "IMAGE_NAME",
            "REGISTRY",
            "VERSION_SOURCE",
            "IMAGE_VERSION",
            "EXTRA_TAGS",
            "DISTRO",
        ]),
        &env("DOCKERHUB_USERNAME", ""),
        &env("DOCKERHUB_TOKEN", ""),
    )?;
    Ok(0)
}

fn inside(root: &Path, path: &str, directory: bool) -> Result<PathBuf> {
    let path = fs::canonicalize(root.join(path))
        .map_err(|_| deny("A required caller build path is unavailable"))?;
    if !path.starts_with(root) || (directory && !path.is_dir()) || (!directory && !path.is_file()) {
        return Err(deny(
            "A caller build path escapes its repository or has the wrong type",
        ));
    }
    Ok(path)
}

pub fn docker_paths() -> Result<u8> {
    let root = root()?;
    inside(&root, &env("BUILD_CONTEXT", ""), true)?;
    inside(&root, &env("DOCKERFILE", ""), false)?;
    let target = env("BUILD_TARGET", "");
    if target.chars().any(|c| c.is_ascii_whitespace() || c == '\0') {
        return Err(deny("build_target contains forbidden whitespace"));
    }
    Ok(0)
}

pub fn docker_resolve() -> Result<u8> {
    let value = policy::docker_resolve(&env_values(&[
        "PUSH",
        "IMAGE_VERSION",
        "BUILD_DATE",
        "AUTO_RESOLVE",
        "INPUT_MULTI_ARCH",
        "INPUT_EXTRA_TAGS",
        "RESOLVED_EXTRA_TAGS",
        "VARS_RUNNER_X64",
        "VARS_RUNNER_ARM64",
    ]))?;
    for key in ["push", "image_version", "build_date", "extra_tags"] {
        write_output(
            key,
            value[key]
                .as_str()
                .ok_or_else(|| deny("Resolved Docker output is malformed"))?,
        )?;
    }
    write_output("matrix", &value["matrix"].to_string())?;
    Ok(0)
}

pub fn docker_platform() -> Result<u8> {
    write_output(
        "value",
        &policy::docker_platform(&env("OVERRIDE", ""), &env("MATRIX_PLATFORM", ""))?,
    )?;
    Ok(0)
}

fn numeric_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|c| c.is_ascii_digit())
        && value.bytes().any(|c| c != b'0')
}

fn digest_directory(path: &Path, run: &str, attempt: &str) -> Result<PathBuf> {
    if !numeric_identifier(run)
        || !numeric_identifier(attempt)
        || path.file_name().and_then(|value| value.to_str())
            != Some(format!("digests-{run}-{attempt}").as_str())
        || !path.is_absolute()
    {
        return Err(deny(
            "Digest artifact directory is not bound to the exact workflow attempt",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| deny("Digest directory has no scoped parent"))?;
    let parent =
        fs::canonicalize(parent).map_err(|_| deny("Digest parent directory is unavailable"))?;
    let mut allowed = vec![PathBuf::from("/tmp"), std::env::temp_dir()];
    if let Some(value) = std::env::var_os("RUNNER_TEMP") {
        allowed.push(value.into());
    }
    if !allowed
        .iter()
        .any(|root| fs::canonicalize(root).is_ok_and(|root| root == parent))
    {
        return Err(deny(
            "Digest artifacts must remain directly under an approved temporary directory",
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(deny("Digest artifact path is not a real owned directory"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(deny(
                "Unable to inspect the exact digest artifact directory",
            ));
        }
    }
    Ok(parent.join(
        path.file_name()
            .ok_or_else(|| deny("Digest directory name is unavailable"))?,
    ))
}

fn digest_root() -> Result<PathBuf> {
    digest_directory(
        Path::new(&env("DIGESTS_DIR", "")),
        &env("GITHUB_RUN_ID", ""),
        &env("GITHUB_RUN_ATTEMPT", ""),
    )
}

pub fn docker_export_digest() -> Result<u8> {
    let name = policy::digest_filename(&env("DIGEST", ""))?;
    let directory = digest_root()?;
    match fs::symlink_metadata(&directory) {
        Ok(_) => fs::remove_dir_all(&directory)
            .map_err(|_| deny("Unable to clear the exact owned digest directory"))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(deny("Unable to inspect the owned digest directory")),
    }
    fs::create_dir(&directory).map_err(|_| deny("Unable to create the owned digest directory"))?;
    fs::write(directory.join(name), [])
        .map_err(|_| deny("Unable to export the verified digest marker"))?;
    Ok(0)
}

fn digest_names(directory: &Path, names: &mut Vec<String>) -> Result<()> {
    for entry in
        fs::read_dir(directory).map_err(|_| deny("Digest artifact directory is unavailable"))?
    {
        let entry = entry.map_err(|_| deny("Unable to enumerate digest artifacts"))?;
        let kind = entry
            .file_type()
            .map_err(|_| deny("Unable to inspect a digest artifact"))?;
        if kind.is_symlink() {
            return Err(deny("Digest artifacts may not follow symlinks"));
        }
        if kind.is_dir() {
            digest_names(&entry.path(), names)?;
        } else if kind.is_file() {
            names.push(
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| deny("Digest marker name is not UTF-8"))?,
            );
        } else {
            return Err(deny("Digest artifact has an unsupported file type"));
        }
    }
    Ok(())
}

pub fn docker_verify_digests() -> Result<u8> {
    let directory = digest_root()?;
    let mut names = Vec::new();
    digest_names(&directory, &mut names)?;
    let expected = env("EXPECTED_DIGESTS", "")
        .parse::<usize>()
        .map_err(|_| deny("Expected digest count is malformed"))?;
    policy::verify_digest_names(&names, expected)?;
    Ok(0)
}

pub fn docker_build_summary() -> Result<u8> {
    let mut value = env_values(&[
        "ARCH",
        "PLATFORM",
        "DIGEST",
        "BUILD_STATUS",
        "BUILD_METADATA",
        "PUSH",
        "IMAGE_REF",
        "IMAGE_VERSION",
        "BUILD_DATE",
    ]);
    value["IMAGE_SIZE_HUMAN"] = json!("Not Assessed");
    value["CONFIG_DIGEST"] = json!("");
    let metadata = env("BUILD_METADATA", "");
    if !metadata.is_empty() {
        match serde_json::from_str::<Value>(&metadata) {
            Ok(metadata) => {
                if let Some(digest) = metadata["containerimage.config.digest"]
                    .as_str()
                    .filter(|value| policy::digest_filename(value).is_ok())
                {
                    value["CONFIG_DIGEST"] = json!(digest);
                }
            }
            Err(_) => eprintln!(
                "::notice::Build metadata could not be assessed; no config digest is claimed."
            ),
        }
    }
    let digest = env("DIGEST", "");
    if value["PUSH"] == "true" && policy::digest_filename(&digest).is_ok() {
        let mut command = Command::new("docker");
        command.args([
            "buildx",
            "imagetools",
            "inspect",
            "--raw",
            &format!("{}@{digest}", env("IMAGE_REF", "")),
        ]);
        let assessed = capture(
            &mut command,
            "Read-only image metadata",
            Duration::from_secs(30),
            None,
        )
        .ok()
        .filter(|result| result.success)
        .and_then(|result| serde_json::from_str::<Value>(&result.stdout).ok())
        .filter(|document| document["config"]["size"].is_u64() && document["layers"].is_array())
        .and_then(|document| container_publication::descriptor_bytes(&document).ok());
        match assessed {
            Some(size) => value["IMAGE_SIZE_HUMAN"] = json!(policy::human_bytes(size)),
            None => eprintln!(
                "::notice::Compressed image size is Not Assessed; the bounded read-only registry probe was unavailable or malformed."
            ),
        }
    }
    summary(&policy::docker_build_summary(&value))?;
    Ok(0)
}

pub fn docker_manifest_summary() -> Result<u8> {
    let mut value = env_values(&[
        "APPLIED_TAGS",
        "DIGEST_COUNT",
        "INDEX_DIGEST",
        "PER_ARCH_SIZES",
        "TOTAL_SIZE_BYTES",
        "SOURCE_REPO",
        "SOURCE_SHA",
        "SOURCE_REF",
        "SERVER_URL",
        "NAMESPACE",
        "IMAGE_NAME",
        "IMAGE_REF",
        "IMAGE_VERSION",
        "TAG_LATEST",
        "BUILD_DATE",
    ]);
    value["TOTAL_SIZE_HUMAN"] = match env("TOTAL_SIZE_BYTES", "").parse::<u64>() {
        Ok(size) => json!(policy::human_bytes(size)),
        Err(_) => {
            if !env("TOTAL_SIZE_BYTES", "").is_empty() {
                eprintln!(
                    "::notice::Total compressed size metadata is malformed; no numeric size is claimed."
                );
            }
            json!("Not Assessed")
        }
    };
    summary(&policy::docker_manifest_summary(&value))?;
    Ok(0)
}

pub fn docker_scout_summary() -> Result<u8> {
    summary(&policy::docker_scout_summary(&env_values(&[
        "IMAGE",
        "COMMAND",
        "SEVERITIES",
        "STATUS",
        "MODE",
        "SARIF_REQUESTED",
        "RECORD_ENV",
    ])))?;
    Ok(0)
}

pub fn pages_account() -> Result<u8> {
    let token = env("API_TOKEN", "");
    provider_release::require_token(token.trim())?;
    let client = http::Github::cloudflare(token.trim())?;
    write_output("value", &policy::pages_account(&client)?)?;
    Ok(0)
}

pub fn pages_preflight() -> Result<u8> {
    policy::pages_preflight(
        &env_values(&[
            "PROJECT_NAME",
            "DEPLOYMENT_ENVIRONMENT",
            "SITE_URL",
            "PUBLIC_DIR",
            "DEPLOY_DIR",
            "WORKING_DIRECTORY",
            "BRANCH",
            "DEPLOY_OVERRIDE",
            "WRANGLER_VERSION",
            "GENERATE_SITEMAP",
            "GENERATE_ROBOTS",
            "GENERATE_SECURITY_TXT",
            "GENERATE_HUMANS_TXT",
            "GENERATE_MANIFEST",
            "GENERATE_HEADERS",
            "SECURITY_CONTACT",
            "MANIFEST_NAME",
            "MANIFEST_THEME_COLOR",
            "MANIFEST_BACKGROUND_COLOR",
            "MANIFEST_DIR",
            "MANIFEST_LANG",
            "MANIFEST_ORIENTATION",
            "HEADERS_PRESETS",
            "HEADERS_HSTS_MAX_AGE",
            "HEADERS_CACHE_ASSETS_PATTERN",
            "DEPLOY_ARTIFACT_NAME",
            "PREBUILD_COMMAND",
            "COPY_FILES",
            "COPY_DIRS",
        ]),
        &env("CLOUDFLARE_API_TOKEN", ""),
    )?;
    Ok(0)
}

pub fn pages_gate() -> Result<u8> {
    let decision = release_metadata::publication_gate(
        &env("DEPLOY_OVERRIDE", ""),
        &env("EVENT_NAME", ""),
        &env("REF", ""),
        &env("DEFAULT_BRANCH", ""),
    )?;
    write_output("deploy", if decision { "true" } else { "false" })?;
    Ok(0)
}

pub fn pages_prebuild() -> Result<u8> {
    let root = root()?;
    let working = env("WORKING_DIRECTORY", "");
    let directory = if working.is_empty() {
        root.clone()
    } else {
        inside(&root, &working, true)?
    };
    let hook = env("PREBUILD_COMMAND", "");
    if hook.is_empty() {
        return Err(deny("A configured trusted prebuild command is required"));
    }
    let result = Workspace(directory).run(
        &ValidationCommand::TrustedHook(hook),
        "Repository-specific validation",
    )?;
    if !result.success {
        return Err(deny(
            "Trusted caller prebuild failed; raw diagnostics remain withheld",
        ));
    }
    Ok(0)
}

fn artifact_directory(root: &Path, relative: &str, clean: bool) -> Result<PathBuf> {
    delivery_files::relative_path(relative, false)?;
    if relative
        .split('/')
        .any(|part| part.eq_ignore_ascii_case(".git"))
    {
        return Err(deny("Artifact staging may not write Git metadata"));
    }
    let candidate = root.join(relative);
    if candidate.exists() {
        let resolved =
            fs::canonicalize(&candidate).map_err(|_| deny("Artifact directory is unavailable"))?;
        if resolved == root
            || !resolved.starts_with(root)
            || !resolved.is_dir()
            || fs::symlink_metadata(&candidate)
                .map_err(|_| deny("Artifact directory metadata is unavailable"))?
                .file_type()
                .is_symlink()
        {
            return Err(deny(
                "Artifact preparation may not clean a repository root or escaping/symlink path",
            ));
        }
        if clean {
            fs::remove_dir_all(&resolved)
                .map_err(|_| deny("Unable to clean the scoped artifact directory"))?;
        }
    } else {
        let ancestor = candidate
            .ancestors()
            .skip(1)
            .find(|path| path.exists())
            .ok_or_else(|| deny("Artifact directory has no existing scoped ancestor"))?;
        if !fs::canonicalize(ancestor)
            .map_err(|_| deny("Unable to inspect artifact ancestor"))?
            .starts_with(root)
        {
            return Err(deny("Artifact directory ancestor escapes the caller"));
        }
    }
    fs::create_dir_all(&candidate)
        .map_err(|_| deny("Unable to prepare the scoped artifact directory"))?;
    fs::canonicalize(candidate).map_err(|_| deny("Prepared artifact directory is unavailable"))
}

pub fn pages_prepare_artifact() -> Result<u8> {
    artifact_directory(
        &root()?,
        &env("DEPLOY_DIR", ""),
        delivery_files::boolean(&env("CLEAN", ""))?,
    )?;
    Ok(0)
}

pub fn pages_humans() -> Result<u8> {
    let root = root()?;
    let directory = artifact_directory(&root, &env("DEPLOY_DIR", ""), false)?;
    let repository = env("REPO", "");
    let owner = env("OWNER", "");
    let server = env("SERVER_URL", "https://github.com");
    let run = env("RUN_ID", "");
    let site = env("SITE_URL", "");
    for value in [&repository, &owner, &server, &run, &site] {
        if value.contains(['\n', '\r', '\0']) {
            return Err(deny("Humans metadata must be single-line"));
        }
    }
    let repository_url = format!("{server}/{repository}");
    let now = chrono::Utc::now();
    let text = format!(
        "/* HUMANS.TXT */\n/* humanstxt.org */\n\n/* TEAM */\n  Name: {owner}\n  Title: Maintainers\n  Contact: {repository_url}\n\n/* THANKS */\n  Blackout Secure Launchpad\n  {repository_url}\n\n/* SITE */\n  Last update: {}\n  Standards: HTML5, CSS3\n  Site: {}\n  Build: {repository_url}/actions/runs/{run}\n  Generated: {}\n",
        now.format("%Y/%m/%d"),
        if site.is_empty() {
            &repository_url
        } else {
            &site
        },
        now.format("%Y-%m-%dT%H:%M:%SZ")
    );
    atomic_write(&directory.join("humans.txt"), &text)?;
    Ok(0)
}

pub fn pages_audit_policy() -> Result<u8> {
    let caller = root()?;
    let destination = artifact_directory(&caller, "hub-generator-config/sync-files/config", false)?;
    let trusted = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .map_err(|_| deny("The trusted Hub policy source is unavailable"))?;
    for name in [
        "sitemap-generator-global-config.json",
        "securitytxt-generator-global-config.json",
        "robotstxt-generator-global-config.json",
        "web-manifest-generator-global-config.json",
    ] {
        let source = trusted.join("sync-files/config").join(name);
        let metadata = fs::metadata(&source)
            .map_err(|_| deny("A required generator policy is unavailable"))?;
        if !metadata.is_file() || metadata.len() > 1024 * 1024 {
            return Err(deny("Generator audit policy exceeds its file budget"));
        }
        let content = fs::read_to_string(source)
            .map_err(|_| deny("Unable to read trusted generator policy"))?;
        serde_json::from_str::<Value>(&content)
            .map_err(|_| deny("Trusted generator audit policy is not valid JSON"))?;
        atomic_write(&destination.join(name), &content)?;
    }
    Ok(0)
}

pub fn pages_ai_bindings() -> Result<u8> {
    let token = env("API_TOKEN", "");
    provider_release::require_token(token.trim())?;
    let client = http::Github::cloudflare(token.trim())?;
    let result = policy::pages_ai_bindings(
        &client,
        &AiBindingInput {
            account: env("ACCOUNT_ID", ""),
            project: env("PROJECT_NAME", ""),
            branch: env("BRANCH", ""),
            ref_name: env("REF_NAME", ""),
            requested: env("AI_BINDINGS", ""),
        },
    )?;
    write_output("changed", if result.changed { "true" } else { "false" })?;
    write_output("bindings", &json!(result.bindings).to_string())?;
    if result.skipped {
        eprintln!(
            "::notice::Pages project does not exist; AI binding reconciliation was explicitly skipped."
        );
    } else {
        summary(&format!(
            "### Cloudflare Pages Workers AI bindings\n\n- Environment: `{}`\n- Added: `{}`\n- Verified binding names: `{}`\n",
            result.environment,
            automation_application::report::cell(&result.added.join(", ")),
            automation_application::report::cell(&result.bindings.join(", "))
        ))?;
    }
    Ok(0)
}

pub fn pages_purge_gate() -> Result<u8> {
    let (decision, reason) = policy::pages_purge_gate(
        &env("DEPLOY_GATE", ""),
        &env("DEPLOY_OUTCOME", ""),
        &env("PURGE_REQUESTED", ""),
        &env("ZONE_ID", ""),
        &env("SITE_URL", ""),
    );
    write_output("purge", if decision { "true" } else { "false" })?;
    write_output("reason", reason)?;
    if reason == "no-zone-source" {
        eprintln!(
            "::notice::Requested cache purge has no explicit zone or site source; not assessed/skipped."
        );
    }
    Ok(0)
}

pub fn pages_summary() -> Result<u8> {
    summary(&policy::pages_summary(&env_values(&[
        "DEPLOYED",
        "DEPLOY_OUTCOME",
        "PROJECT_NAME",
        "DEPLOY_DIR",
        "BRANCH",
        "SITE_URL",
        "DEPLOYMENT_ENVIRONMENT",
        "DEPLOYMENT_URL",
        "DEPLOYMENT_ID",
        "DEPLOYMENT_ALIAS",
        "PAGES_ENVIRONMENT",
        "PURGE_DECISION",
        "PURGE_REASON",
        "PURGED",
        "PURGE_HTTP",
    ])))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_preparation_cannot_remove_the_repository_or_follow_an_escape() {
        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        fs::write(root.join("keep"), "source data\n").unwrap();
        assert!(artifact_directory(&root, ".", true).is_err());
        assert_eq!(
            fs::read_to_string(root.join("keep")).unwrap(),
            "source data\n"
        );
        fs::create_dir(root.join("dist")).unwrap();
        fs::write(root.join("dist/old"), "old artifact\n").unwrap();
        let staged = artifact_directory(&root, "dist", true).unwrap();
        assert!(staged.is_dir());
        assert!(!staged.join("old").exists());
        assert!(root.join("keep").is_file());
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("keep"), "outside\n").unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("escape")).unwrap();
            assert!(artifact_directory(&root, "escape", true).is_err());
            assert!(outside.path().join("keep").is_file());
        }
    }

    #[test]
    fn digest_cleanup_requires_the_exact_attempt_and_a_direct_temporary_parent() {
        assert!(digest_directory(Path::new("/"), "123", "1").is_err());
        assert!(digest_directory(Path::new("/tmp/digests-123-1"), "124", "1").is_err());
        assert!(digest_directory(Path::new("/tmp/digests-123-1"), "123", "main").is_err());
        let directory = tempfile::tempdir().unwrap();
        assert!(digest_directory(&directory.path().join("digests-123-1"), "123", "1").is_err());
    }
}
