use crate::{Workspace, append, env, output};
use automation_application::{Command, CommandRunner, delivery_files as policy};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

fn inputs(keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).into(), json!(v))))
            .collect(),
    )
}
fn raw(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
pub fn build_args() -> crate::error::Result<u8> {
    let args = policy::build_args(&inputs(&[
        "IMAGE_VERSION",
        "VERSION_BUILD_ARG",
        "INJECT_OCI",
        "BUILD_DATE",
        "VCS_REF",
        "VCS_URL",
        "USER_BUILD_ARGS",
    ]))?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random)
        .map_err(|_| crate::error::message!("Output framing entropy unavailable"))?;
    let delimiter = format!(
        "bos_build_args_{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    output("build_args", &args, Some(&delimiter))?;
    Ok(0)
}
pub fn pages_command() -> crate::error::Result<u8> {
    let command = policy::pages_command(&inputs(&[
        "DEPLOY_DIR",
        "PROJECT_NAME",
        "BRANCH",
        "COMMIT_MESSAGE",
        "EXTRA_ARGS",
    ]))?;
    output("command", &command, None)?;
    Ok(0)
}
fn inside(root: &Path, path: &Path) -> crate::error::Result<PathBuf> {
    if path.exists() {
        let canonical = std::fs::canonicalize(path)?;
        if !canonical.starts_with(root) {
            crate::error::bail!("Path or symlink escapes the approved workspace");
        }
        return Ok(canonical);
    }
    let parent = path
        .parent()
        .ok_or_else(|| crate::error::message!("Path has no approved parent"))?;
    let parent = inside(root, parent)?;
    Ok(parent.join(
        path.file_name()
            .ok_or_else(|| crate::error::message!("Invalid contained path"))?,
    ))
}
fn install(root: &Path, target: &Path, bytes: &[u8], replace: bool) -> crate::error::Result<()> {
    inside(root, target)?;
    if target.exists() && !replace {
        crate::error::bail!("Generated target already exists; explicitly allow replacement");
    }
    if std::fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_symlink()) {
        crate::error::bail!("Refusing to overwrite a symlink target");
    }
    let parent = target
        .parent()
        .ok_or_else(|| crate::error::message!("Target directory missing"))?;
    let mut temp = tempfile::Builder::new()
        .prefix(".bos-generated-")
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    if replace {
        temp.persist(target)
            .map_err(|_| crate::error::message!("Generated-file replacement failed"))?;
    } else {
        temp.persist_noclobber(target).map_err(|_| {
            crate::error::message!("Generated-file creation lost a race; no overwrite performed")
        })?;
    }
    Ok(())
}
pub fn sniff() -> crate::error::Result<u8> {
    let image = raw("IMAGE_REF", "");
    let supported = raw("SUPPORTED_DEVICE_TYPES", "");
    let platforms = if image.is_empty() || !supported.is_empty() {
        String::new()
    } else {
        let runner = Workspace(std::env::current_dir()?);
        match runner.run(
            &Command::Argv(vec![
                "docker".into(),
                "buildx".into(),
                "imagetools".into(),
                "inspect".into(),
                image,
                "--format".into(),
                "{{json .}}".into(),
            ]),
            "Balena image platform sniff",
        ) {
            Ok(result) if result.success => serde_json::from_str::<Value>(&result.stdout)
                .ok()
                .map(|v| policy::sniff(&v))
                .unwrap_or_default(),
            _ => {
                eprintln!(
                    "::warning::Image manifest sniff unavailable; falling through to configured architectures/platforms."
                );
                String::new()
            }
        }
    };
    output("platforms", &platforms, None)?;
    Ok(0)
}
pub fn balena() -> crate::error::Result<u8> {
    let input = inputs(&[
        "OUT_PATH",
        "BLOCK_NAME",
        "BLOCK_VERSION",
        "BLOCK_TYPE",
        "BLOCK_DESCRIPTION",
        "BLOCK_POST_PROVISIONING",
        "ASSETS_REPO_URL",
        "ASSETS_LOGO_URL",
        "EMIT_ASSETS",
        "DEFAULT_DEVICE_TYPE",
        "SUPPORTED_DEVICE_TYPES",
        "ARCHITECTURES",
        "PLATFORMS",
        "SNIFFED_PLATFORMS",
        "GITHUB_SERVER_URL",
        "GITHUB_REPOSITORY",
    ]);
    let doc = policy::balena(&input)?;
    let yaml = crate::yaml::emit(&doc)?;
    let reparsed: Value = crate::yaml::parse(&yaml)?;
    if reparsed != doc {
        crate::error::bail!("Balena manifest serialization changed scalar types");
    }
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    let path = automation_application::release_metadata::s(&input, "OUT_PATH", "").trim();
    install(&root, &root.join(path), yaml.as_bytes(), true)?;
    output("path", path, None)?;
    Ok(0)
}
pub fn generated(headers: bool) -> crate::error::Result<u8> {
    let directory = raw("OUTPUT_DIR", "");
    policy::relative_path(&directory, true)?;
    if !Path::new(&directory).is_dir() {
        crate::error::bail!("output_dir does not exist; stage the deploy directory first");
    }
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    let dir = inside(&root, &root.join(&directory))?;
    let replace = policy::boolean(&raw("REPLACE_EXISTING", "false"))?;
    let input = inputs(&[
        "PRESETS",
        "CSP",
        "HSTS_MAX_AGE",
        "PERMISSIONS_POLICY",
        "CACHE_HTML_CONTROL",
        "CACHE_ASSETS_PATTERN",
        "CACHE_ASSETS_CONTROL",
        "GENERATE_COMMON_CONTENT_HEADERS",
        "COMMON_SECURITY_TXT_CACHE_CONTROL",
        "COMMON_ROBOTS_TXT_CACHE_CONTROL",
        "COMMON_SITEMAP_XML_CACHE_CONTROL",
        "COMMON_HUMANS_TXT_CACHE_CONTROL",
        "CUSTOM_RULES",
        "REPLACE_EXISTING",
        "SITE_URL",
        "CANONICAL_HOST_REDIRECT",
        "SECURITY_TXT_REDIRECT",
    ]);
    let (name, text, counts) = if headers {
        let existing = [
            ".well-known/security.txt",
            "robots.txt",
            "sitemap.xml",
            "humans.txt",
        ]
        .into_iter()
        .filter(|p| dir.join(p).exists())
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let (text, count) = policy::headers(&input, &existing)?;
        ("_headers", text, vec![("rule_count", count)])
    } else {
        let (text, static_count, dynamic_count) = policy::redirects(&input)?;
        (
            "_redirects",
            text,
            vec![
                ("redirect_count", static_count + dynamic_count),
                ("static_redirect_count", static_count),
                ("dynamic_redirect_count", dynamic_count),
            ],
        )
    };
    let target = dir.join(name);
    install(&root, &target, text.as_bytes(), replace)?;
    output(
        "path",
        target
            .to_str()
            .ok_or_else(|| crate::error::message!("Non-UTF8 generated path"))?,
        None,
    )?;
    for (key, count) in &counts {
        output(key, &count.to_string(), None)?;
    }
    let summary = env("GITHUB_STEP_SUMMARY", "");
    if !summary.is_empty() {
        let preview = automation_application::report::redact(
            &text.lines().take(40).collect::<Vec<_>>().join("\n"),
            "***",
        );
        let mut md = format!(
            "### Cloudflare Pages `{name}` generated\n\n- **Output:** `{directory}/{name}`\n"
        );
        for (key, count) in counts {
            md.push_str(&format!("- **{key}:** {count}\n"));
        }
        md.push_str(&format!("\n<details><summary>Generated `{name}` (first 40 lines)</summary>\n\n```\n{preview}\n```\n\n</details>\n"));
        append(&summary, &md)?;
    }
    println!("Wrote {name} after complete validation.");
    Ok(0)
}
fn copy_tree(root: &Path, source: &Path, destination: &Path) -> crate::error::Result<()> {
    inside(root, source)?;
    inside(root, destination)?;
    if source.starts_with(destination) || destination.starts_with(source) {
        crate::error::bail!("Source/deploy recursion is not allowed");
    }
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let source = entry.path();
        let target = destination.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            crate::error::bail!(
                "Recursive staging refuses symlinks; materialize intended static assets explicitly"
            );
        }
        if kind.is_dir() {
            copy_tree(root, &source, &target)?;
        } else if kind.is_file() {
            inside(root, &target)?;
            std::fs::copy(source, target)?;
        }
    }
    Ok(())
}
fn glob_files(public: &Path, pattern: &str) -> crate::error::Result<Vec<PathBuf>> {
    let mut candidates = vec![public.to_path_buf()];
    for component in pattern.split('/').filter(|p| !p.is_empty() && *p != ".") {
        let matcher = globset::GlobBuilder::new(component)
            .literal_separator(true)
            .build()?
            .compile_matcher();
        let mut next = vec![];
        for directory in candidates {
            inside(public, &directory)?;
            if !directory.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                let name = entry.file_name();
                if name.to_string_lossy().starts_with('.') && !component.starts_with('.') {
                    continue;
                }
                if matcher.is_match(&name) {
                    next.push(entry.path());
                }
            }
        }
        candidates = next;
    }
    candidates.sort();
    Ok(candidates)
}
pub fn stage() -> crate::error::Result<u8> {
    let public = raw("PUBLIC_DIR", ".");
    let deploy = raw("DEPLOY_DIR", "./dist");
    policy::relative_path(&public, false)?;
    policy::relative_path(&deploy, false)?;
    let clean = policy::boolean(&raw("CLEAN", "true"))?;
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    let public = inside(&root, &root.join(public))?;
    let deploy_path = root.join(&deploy);
    if std::fs::symlink_metadata(&deploy_path).is_ok_and(|m| m.file_type().is_symlink()) {
        crate::error::bail!("Deploy directory must not be a symlink");
    }
    let destination = inside(&root, &deploy_path)?;
    if destination == root
        || destination == public
        || destination.components().any(|c| c.as_os_str() == ".git")
    {
        crate::error::bail!("Refusing to clean/stage a repository, source or Git metadata root");
    }
    if clean && destination.is_dir() {
        std::fs::remove_dir_all(&destination)?;
    }
    std::fs::create_dir_all(&destination)?;
    for entry in raw("COPY_FILES", "")
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        policy::relative_path(entry, false)?;
        let candidates = glob_files(&public, entry)?;
        let mut matched = false;
        for source in candidates {
            if !source.is_file() {
                crate::error::bail!(
                    "copy_files matched a non-file; recursive copies belong in copy_dirs"
                );
            }
            inside(&public, &source)?;
            let target = destination.join(
                source
                    .file_name()
                    .ok_or_else(|| crate::error::message!("Missing staged filename"))?,
            );
            inside(&root, &target)?;
            if std::fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
                crate::error::bail!("Staging target is a symlink");
            }
            std::fs::copy(source, target)?;
            matched = true;
        }
        if !matched {
            crate::error::bail!("copy_files entry matched nothing under public_dir");
        }
    }
    for entry in raw("COPY_DIRS", "")
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (src, dest) = entry
            .split_once(':')
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .unwrap_or_else(|| {
                (
                    entry.to_owned(),
                    Path::new(entry)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                )
            });
        policy::relative_path(&src, false)?;
        policy::relative_path(&dest, false)?;
        let source = inside(&root, &public.join(src))?;
        if !source.is_dir() {
            crate::error::bail!("copy_dirs source is not a directory");
        }
        let mut target = destination.join(dest);
        inside(&root, &target)?;
        if target.is_dir() {
            target = target.join(
                source
                    .file_name()
                    .ok_or_else(|| crate::error::message!("Missing source directory name"))?,
            );
        }
        copy_tree(&root, &source, &target)?;
    }
    println!("Staged contained static-site contents in {deploy}.");
    Ok(0)
}
