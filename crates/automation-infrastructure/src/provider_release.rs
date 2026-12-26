use crate::{env, http::Github, output};
use automation_application::provider_release as policy;
use std::{io::Write, path::Path};
fn raw(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}
pub fn cf_id() -> crate::error::Result<u8> {
    let id = policy::cloudflare_id(
        &raw("INPUT_VALUE", ""),
        &raw("FALLBACK_VALUE", ""),
        &raw("KIND", "id"),
    )?;
    output("value", &id, None)?;
    Ok(0)
}
pub fn cf_project() -> crate::error::Result<u8> {
    let token = raw("API_TOKEN", "");
    policy::require_token(&token)?;
    let branch = policy::project_exists(
        &Github::cloudflare(&token)?,
        &raw("ACCOUNT_ID", ""),
        &raw("PROJECT_NAME", ""),
    )?;
    output("exists", "true", None)?;
    output("production_branch", &branch, None)?;
    Ok(0)
}
pub fn cf_purge() -> crate::error::Result<u8> {
    let token = raw("API_TOKEN", "").trim().to_owned();
    policy::require_token(&token)?;
    let result = policy::purge(
        &Github::cloudflare(&token)?,
        &raw("ZONE_ID", ""),
        &raw("FALLBACK_ZONE_ID", ""),
        &raw("SITE_URL", ""),
    )?;
    output("zone_id", &result.zone_id, None)?;
    output("purged", &result.purged.to_string(), None)?;
    output("http_code", &result.http_code.to_string(), None)?;
    if !result.purged {
        let detail = match result.http_code {
            401 | 403 => "Token authenticated but lacks Zone Cache Purge permission",
            429 => "Cloudflare rate-limited the purge",
            500..=599 => "Cloudflare provider error; inspect status before any retry",
            _ => "Cloudflare did not acknowledge a successful purge",
        };
        eprintln!("::error::{detail}; HTTP {}.", result.http_code);
        return Ok(1);
    }
    println!("Cache purge acknowledged.");
    Ok(0)
}
pub fn dockerhub_preflight() -> crate::error::Result<u8> {
    let path = raw("README_FILEPATH", "./README.md");
    policy::dockerhub_preflight(
        &raw("REPOSITORY", ""),
        &raw("USERNAME", ""),
        &raw("PASSWORD", ""),
        &path,
        &raw("ENABLE_URL_COMPLETION", "true"),
    )?;
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    let canonical = std::fs::canonicalize(&path)?;
    if !canonical.starts_with(&root) || !canonical.is_file() {
        crate::error::bail!("Docker Hub README is missing or escapes repository scope");
    }
    let short = raw("SHORT_DESCRIPTION", "");
    let normalized = policy::short_description(&short);
    if short.chars().count() > 100 {
        println!("::warning::Docker Hub short description exceeded 100 characters; truncated.");
    }
    output("short_description", &normalized, Some("__BOS_EOF__"))?;
    Ok(0)
}
pub fn dockerhub_render() -> crate::error::Result<u8> {
    let path = raw("README_FILEPATH", "./README.md");
    let root = std::fs::canonicalize(std::env::current_dir()?)?;
    let canonical = std::fs::canonicalize(&path)?;
    if !canonical.starts_with(&root) || !canonical.is_file() {
        crate::error::bail!("Docker Hub README escapes repository scope");
    }
    let readme = std::fs::read_to_string(canonical)?;
    let permalink = format!(
        "{}/{}/blob/{}/{}",
        env("GITHUB_SERVER_URL", "https://github.com"),
        env("GITHUB_REPOSITORY", ""),
        env("GITHUB_SHA", ""),
        path
    );
    let result = policy::dockerhub_readme(&readme, &permalink)?;
    let temp = env("RUNNER_TEMP", &std::env::temp_dir().to_string_lossy());
    let mut file = tempfile::Builder::new()
        .prefix("dockerhub-readme-")
        .suffix(".md")
        .tempfile_in(Path::new(&temp))?;
    file.write_all(result.body.as_bytes())?;
    let (_, persisted) = file.keep()?;
    output(
        "readme",
        persisted
            .to_str()
            .ok_or_else(|| crate::error::message!("Invalid rendered description path"))?,
        None,
    )?;
    output("trimmed", &result.trimmed.to_string(), None)?;
    output("reason", result.reason, None)?;
    output("original_size", &result.original_size.to_string(), None)?;
    output("final_size", &result.body.len().to_string(), None)?;
    Ok(0)
}
