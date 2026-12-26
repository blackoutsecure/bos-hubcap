use crate::{Result, release_metadata::s};
use automation_domain::PolicyError;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::HashSet;
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn boolean(value: &str) -> Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(error("Expected exact 'true' or 'false' flag")),
    }
}
pub fn relative_path(value: &str, no_whitespace: bool) -> Result<()> {
    if value.is_empty()
        || value.starts_with('/')
        || value.contains("..")
        || value.contains(['\n', '\r', '\\'])
        || (no_whitespace && value.chars().any(char::is_whitespace))
    {
        return Err(error(
            "Path must be nonempty and repository-relative without traversal or forbidden whitespace",
        ));
    }
    Ok(())
}
pub fn build_args(input: &Value) -> Result<String> {
    let inject = boolean(s(input, "INJECT_OCI", "true"))?;
    let arg = s(input, "VERSION_BUILD_ARG", "");
    let version = s(input, "IMAGE_VERSION", "");
    let mut args = vec![];
    if !arg.is_empty() {
        if !Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$")
            .unwrap()
            .is_match(arg)
            || version.is_empty()
        {
            return Err(error("Valid version_build_arg requires image_version"));
        }
        args.push(format!("{arg}={version}"));
    }
    if inject {
        for key in ["BUILD_DATE", "VCS_REF", "VCS_URL"] {
            let value = s(input, key, "");
            if value.is_empty() {
                return Err(error(
                    "OCI injection requires build_date, vcs_ref and vcs_url",
                ));
            }
            args.push(format!("{key}={value}"));
        }
    }
    let caller = s(input, "USER_BUILD_ARGS", "");
    if !caller.is_empty() {
        args.push(caller.to_owned());
    }
    Ok(args.join("\n"))
}
pub fn pages_command(input: &Value) -> Result<String> {
    let directory = s(input, "DEPLOY_DIR", "");
    relative_path(directory, false)?;
    let project = s(input, "PROJECT_NAME", "");
    if !Regex::new(r"^[a-z0-9]([a-z0-9-]{0,56}[a-z0-9])?$")
        .unwrap()
        .is_match(project)
    {
        return Err(error("Unsafe Cloudflare Pages project name"));
    }
    let mut args = vec![
        "pages".into(),
        "deploy".into(),
        directory.to_owned(),
        "--project-name".into(),
        project.to_owned(),
    ];
    for (key, flag) in [
        ("BRANCH", "--branch"),
        ("COMMIT_MESSAGE", "--commit-message"),
    ] {
        let value = s(input, key, "");
        if !value.is_empty() {
            args.extend([flag.into(), value.to_owned()]);
        }
    }
    args.extend(
        s(input, "EXTRA_ARGS", "")
            .split_whitespace()
            .map(str::to_owned),
    );
    if args.iter().any(|a| a.contains(['\n', '\r', '\t', ' '])) {
        return Err(error(
            "Wrangler-action v4 command tokens must not contain whitespace",
        ));
    }
    Ok(args.join(" "))
}
fn list(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    raw.lines()
        .flat_map(|l| l.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .filter(|s| seen.insert(s.clone()))
        .collect()
}
fn devices(arch: &str) -> Option<&'static [&'static str]> {
    match arch {
        "aarch64" => Some(&[
            "raspberrypi4-64",
            "raspberrypi5",
            "raspberrypi3-64",
            "raspberrypi400-64",
            "raspberrypizero2w-64",
            "raspberrypi-cm4-ioboard",
            "generic-aarch64",
        ]),
        "amd64" => Some(&["genericx86-64-ext", "intel-nuc", "generic-amd64"]),
        "armv7hf" => Some(&[
            "raspberrypi3",
            "raspberrypi4",
            "raspberrypi400",
            "fincm3",
            "generic-armv7ahf",
        ]),
        "rpi" => Some(&[
            "raspberry-pi2",
            "raspberry-pi",
            "raspberrypi-zero",
            "raspberrypi-zero-w",
        ]),
        "i386" => Some(&["generic-i386"]),
        _ => None,
    }
}
fn arch(platform: &str) -> Option<&'static str> {
    let p = platform.trim().to_lowercase();
    let p = p.strip_prefix("linux/").unwrap_or(&p);
    match p {
        "amd64" | "x86_64" => Some("amd64"),
        "arm64" | "arm64/v8" | "aarch64" => Some("aarch64"),
        "arm/v7" => Some("armv7hf"),
        "arm/v6" => Some("rpi"),
        "386" | "i386" => Some("i386"),
        _ => None,
    }
}
fn expand(arches: &[String]) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut result = vec![];
    for a in arches {
        for device in devices(a).ok_or_else(|| error("Unknown Balena architecture"))? {
            if seen.insert(*device) {
                result.push((*device).to_owned());
            }
        }
    }
    Ok(result)
}
pub fn balena(input: &Value) -> Result<Value> {
    let path = s(input, "OUT_PATH", "").trim();
    if path.is_empty()
        || path.starts_with('/')
        || path.split('/').any(|p| p == "..")
        || path.contains('\\')
    {
        return Err(error("out_path must be nonempty and repository-relative"));
    }
    let name = s(input, "BLOCK_NAME", "").trim();
    let version = s(input, "BLOCK_VERSION", "").trim();
    if name.is_empty() || version.is_empty() {
        return Err(error("Balena name and version are required"));
    }
    let mut supported = list(s(input, "SUPPORTED_DEVICE_TYPES", ""));
    if supported.is_empty() {
        let sniffed = s(input, "SNIFFED_PLATFORMS", "").trim();
        if !sniffed.is_empty() {
            let arches = list(sniffed)
                .iter()
                .filter_map(|s| arch(s).map(str::to_owned))
                .collect::<Vec<_>>();
            if arches.is_empty() {
                return Err(error("Image sniff returned no mapped Balena architecture"));
            }
            supported = expand(&arches)?;
        }
    }
    if supported.is_empty() {
        let arches = list(s(input, "ARCHITECTURES", ""));
        if !arches.is_empty() {
            supported = expand(&arches)?;
        }
    }
    if supported.is_empty() {
        let arches = list(s(input, "PLATFORMS", ""))
            .iter()
            .map(|p| {
                arch(p)
                    .map(str::to_owned)
                    .ok_or_else(|| error("Unmapped Docker platform for Balena"))
            })
            .collect::<Result<Vec<_>>>()?;
        supported = expand(&arches)?;
    }
    if supported.is_empty() {
        return Err(error("No supported device types could be resolved"));
    }
    let default = s(input, "DEFAULT_DEVICE_TYPE", "").trim();
    let default = if default.is_empty() {
        &supported[0]
    } else {
        default
    };
    if !supported.iter().any(|s| s == default) {
        return Err(error(
            "default_device_type must appear in supportedDeviceTypes",
        ));
    }
    let emit = boolean(&s(input, "EMIT_ASSETS", "true").trim().to_lowercase())?;
    let repo = s(input, "ASSETS_REPO_URL", "").trim();
    let repo = if emit && repo.is_empty() {
        format!(
            "{}/{}",
            s(input, "GITHUB_SERVER_URL", "https://github.com"),
            s(input, "GITHUB_REPOSITORY", "")
        )
    } else {
        repo.into()
    };
    let logo = s(input, "ASSETS_LOGO_URL", "").trim();
    if (!repo.is_empty() && !repo.starts_with("https://"))
        || (!logo.is_empty() && !logo.starts_with("https://"))
    {
        return Err(error("Balena asset URLs must start with https://"));
    }
    let mut doc = json!({"name":name});
    let description = s(input, "BLOCK_DESCRIPTION", "").trim();
    if !description.is_empty() {
        doc["description"] = json!(description);
    }
    let post = s(input, "BLOCK_POST_PROVISIONING", "");
    if !post.trim().is_empty() {
        doc["post-provisioning"] = json!(post);
    }
    doc["version"] = json!(version);
    let kind = s(input, "BLOCK_TYPE", "sw.block").trim();
    doc["type"] = json!(if kind.is_empty() { "sw.block" } else { kind });
    if emit {
        doc["assets"] = json!({"repository":{"type":"blob.asset","data":{"url":repo}}});
        if !logo.is_empty() {
            doc["assets"]["logo"] = json!({"type":"blob.asset","data":{"url":logo}});
        }
    }
    doc["data"] = json!({"defaultDeviceType":default,"supportedDeviceTypes":supported});
    Ok(doc)
}
pub fn sniff(input: &Value) -> String {
    let manifest = &input["manifest"];
    let entries = manifest["manifests"].as_array().filter(|v| !v.is_empty());
    let candidates = if let Some(entries) = entries {
        entries.iter().map(|v| &v["platform"]).collect::<Vec<_>>()
    } else {
        vec![&manifest["config"]["platform"], &input["platform"]]
    };
    let mut out = vec![];
    for platform in candidates {
        let os = platform["os"].as_str().unwrap_or("");
        if !os.is_empty() && os != "linux" {
            continue;
        }
        let a = platform["architecture"].as_str().unwrap_or("").trim();
        let variant = platform["variant"].as_str().unwrap_or("").trim();
        if a.is_empty() {
            continue;
        }
        let token = if variant.is_empty() {
            format!("linux/{a}")
        } else {
            format!("linux/{a}/{variant}")
        };
        if !out.contains(&token) {
            out.push(token);
        }
        if entries.is_none() {
            break;
        }
    }
    out.join(",")
}
const HEADER_BANNER: &str = concat!(
    "# ============================================================================\n",
    "# AUTO-GENERATED by .github/actions/cf-pages-headers-generate in\n",
    "# blackoutsecure/bos-automation-hub. DO NOT EDIT BY HAND — your changes\n",
    "# will be overwritten on the next deploy. To change rules, update the\n",
    "# `cloudflare_headers_*` inputs (or the `cloudflare.headers.*` block in\n",
    "# `.github/bos-universal-config.json` when called through the launchpad).\n#\n",
    "# Format reference:\n#   https://developers.cloudflare.com/pages/configuration/headers/\n",
    "# Limits: 100 rule blocks max; 2000 chars per line max.\n",
    "# ============================================================================\n\n"
);
pub fn headers(input: &Value, existing: &[String]) -> Result<(String, usize)> {
    boolean(s(input, "REPLACE_EXISTING", "false"))?;
    let common = boolean(s(input, "GENERATE_COMMON_CONTENT_HEADERS", "true"))?;
    let hsts = s(input, "HSTS_MAX_AGE", "63072000");
    if hsts.is_empty() || !hsts.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error("hsts_max_age must be a non-negative integer"));
    }
    let permissions = s(
        input,
        "PERMISSIONS_POLICY",
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
    );
    let csp = s(input, "CSP", "");
    let html = s(
        input,
        "CACHE_HTML_CONTROL",
        "public, max-age=0, must-revalidate",
    );
    let assets_pattern = s(input, "CACHE_ASSETS_PATTERN", "/assets/*");
    let assets = s(
        input,
        "CACHE_ASSETS_CONTROL",
        "public, max-age=31536000, immutable",
    );
    if !assets_pattern.starts_with('/')
        && !assets_pattern.starts_with("http://")
        && !assets_pattern.starts_with("https://")
    {
        return Err(error(
            "cache_assets_pattern must start with / or http(s)://",
        ));
    }
    for value in [permissions, csp, html, assets_pattern, assets] {
        if value.contains(['\n', '\r']) {
            return Err(error("Preset header values must not contain newlines"));
        }
    }
    let mut presets = vec![];
    for token in s(input, "PRESETS", "security,cache")
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
    {
        if !["security", "cache", "cors-fonts", "opkg-feed", "none"].contains(&token.as_str()) {
            return Err(error("Unknown header preset"));
        }
        if !presets.contains(&token) {
            presets.push(token);
        }
    }
    if presets.iter().any(|p| p == "none") {
        if presets.len() != 1 {
            return Err(error("preset 'none' must appear alone"));
        }
        presets.clear();
    }
    let mut output = HEADER_BANNER.to_owned();
    let block = |out: &mut String, path: &str, headers: &[(&str, &str)]| {
        out.push_str(path);
        out.push('\n');
        for (name, value) in headers {
            out.push_str(&format!("  {name}: {value}\n"));
        }
        out.push('\n');
    };
    for preset in presets {
        output.push_str(&format!("# --- preset: {preset} ---\n"));
        match preset.as_str() {
            "security" => {
                output.push_str("/*\n  X-Frame-Options: DENY\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: strict-origin-when-cross-origin\n  X-XSS-Protection: 0\n");
                if !permissions.is_empty() {
                    output.push_str(&format!("  Permissions-Policy: {permissions}\n"));
                }
                if hsts != "0" {
                    output.push_str(&format!(
                        "  Strict-Transport-Security: max-age={hsts}; includeSubDomains; preload\n"
                    ));
                }
                if !csp.is_empty() {
                    output.push_str(&format!("  Content-Security-Policy: {csp}\n"));
                }
                output.push('\n');
            }
            "cache" => {
                if !html.is_empty() {
                    block(&mut output, "/*", &[("Cache-Control", html)]);
                }
                block(&mut output, assets_pattern, &[("Cache-Control", assets)]);
                block(
                    &mut output,
                    "/favicon.ico",
                    &[("Cache-Control", "public, max-age=604800")],
                );
                block(
                    &mut output,
                    "/site.webmanifest",
                    &[("Cache-Control", "public, max-age=86400")],
                );
                for ext in ["png", "jpg", "jpeg", "svg", "webp", "gif", "avif"] {
                    block(
                        &mut output,
                        &format!("/*.{ext}"),
                        &[("Cache-Control", "public, max-age=2592000")],
                    );
                }
                block(
                    &mut output,
                    "/sw.js",
                    &[("Cache-Control", "public, max-age=0, must-revalidate")],
                );
            }
            "cors-fonts" => {
                for ext in ["woff2", "woff"] {
                    block(
                        &mut output,
                        &format!("/*.{ext}"),
                        &[
                            ("Cache-Control", "public, max-age=31536000, immutable"),
                            ("Access-Control-Allow-Origin", "*"),
                        ],
                    );
                }
            }
            "opkg-feed" => {
                block(
                    &mut output,
                    "/*.ipk",
                    &[("Content-Type", "application/octet-stream")],
                );
                for name in ["Packages", "Packages.gz", "Packages.sig"] {
                    block(
                        &mut output,
                        &format!("/*/{name}"),
                        &[("Cache-Control", "no-cache")],
                    );
                }
            }
            _ => unreachable!(),
        }
    }
    let common_files = [
        (
            ".well-known/security.txt",
            "text/plain; charset=utf-8",
            "COMMON_SECURITY_TXT_CACHE_CONTROL",
        ),
        (
            "robots.txt",
            "text/plain; charset=utf-8",
            "COMMON_ROBOTS_TXT_CACHE_CONTROL",
        ),
        (
            "sitemap.xml",
            "application/xml; charset=utf-8",
            "COMMON_SITEMAP_XML_CACHE_CONTROL",
        ),
        (
            "humans.txt",
            "text/plain; charset=utf-8",
            "COMMON_HUMANS_TXT_CACHE_CONTROL",
        ),
    ];
    for (_, _, key) in common_files {
        if s(input, key, "public, max-age=86400").contains(['\n', '\r']) {
            return Err(error(
                "Common-content cache values must not contain newlines",
            ));
        }
    }
    if common {
        output.push_str("# --- preset: common-content ---\n");
        for (file, kind, key) in common_files {
            if existing.iter().any(|p| p == file) {
                let cache = s(input, key, "public, max-age=86400");
                let mut values = vec![("Content-Type", kind)];
                if !cache.is_empty() {
                    values.push(("Cache-Control", cache));
                }
                block(&mut output, &format!("/{file}"), &values);
            }
        }
    }
    let custom = s(input, "CUSTOM_RULES", "");
    if !custom.trim().is_empty() {
        output.push_str(&format!(
            "# --- custom_rules (appended verbatim) ---\n{custom}\n\n"
        ));
    }
    if output.lines().any(|line| line.chars().count() > 2000) {
        return Err(error("Generated _headers has a line exceeding 2000 chars"));
    }
    let count = output
        .lines()
        .filter(|l| {
            !l.trim().is_empty()
                && !l.trim_start().starts_with('#')
                && !l.starts_with(char::is_whitespace)
        })
        .count();
    if count == 0 || count > 100 {
        return Err(error("Generated _headers must contain 1..100 rule blocks"));
    }
    Ok((output, count))
}
const REDIRECT_BANNER: &str = concat!(
    "# ============================================================================\n",
    "# AUTO-GENERATED by .github/actions/cf-pages-redirects-generate in\n",
    "# blackoutsecure/bos-automation-hub. DO NOT EDIT BY HAND — your changes\n",
    "# will be overwritten on the next deploy. To change rules, update the\n",
    "# `cloudflare_redirects_*` inputs (or the `cloudflare.redirects.*` block in\n",
    "# `.github/bos-universal-config.json` when called through the launchpad).\n",
    "# Built-in defaults: canonical host redirect and /security.txt redirect.\n#\n",
    "# Format reference:\n#   https://developers.cloudflare.com/pages/configuration/redirects/\n",
    "# Limits: 2,000 static redirects + 100 dynamic redirects; 1,000 chars per line.\n",
    "# ============================================================================\n\n"
);
pub fn redirects(input: &Value) -> Result<(String, usize, usize)> {
    boolean(s(input, "REPLACE_EXISTING", "false"))?;
    let canonical = boolean(s(input, "CANONICAL_HOST_REDIRECT", "true"))?;
    let security = boolean(s(input, "SECURITY_TXT_REDIRECT", "true"))?;
    let site = s(input, "SITE_URL", "");
    let custom = s(input, "CUSTOM_RULES", "");
    let host = if site.is_empty() {
        ""
    } else {
        Regex::new(r"^https?://([^/]+)")
            .unwrap()
            .captures(site)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .ok_or_else(|| error("site_url must be http(s):// with a host"))?
    };
    if canonical && host.is_empty() {
        return Err(error(
            "site_url is required when canonical_host_redirect is true",
        ));
    }
    if !canonical && !security && custom.trim().is_empty() {
        return Err(error("At least one redirect declaration is required"));
    }
    let mut output = REDIRECT_BANNER.to_owned();
    if security {
        output.push_str("/security.txt /.well-known/security.txt 301\n");
    }
    if canonical {
        let alternate = if let Some(bare) = host.strip_prefix("www.") {
            bare.to_owned()
        } else {
            format!("www.{host}")
        };
        let base = site.strip_suffix('/').unwrap_or(site);
        output.push_str(&format!("https://{alternate}/* {base}/:splat 301!\n"));
    }
    output.push_str(custom);
    output.push_str("\n\n");
    let (mut static_count, mut dynamic_count) = (0, 0);
    let mut previous_dynamic = false;
    for line in output.lines() {
        if line.chars().count() > 1000 {
            return Err(error(
                "Generated _redirects has a line exceeding 1000 chars",
            ));
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts = line.split_whitespace().collect::<Vec<_>>();
        if !(2..=3).contains(&parts.len()) {
            return Err(error(
                "Each redirect declaration must contain two or three whitespace-separated fields",
            ));
        }
        let dynamic = parts[0].contains(['*', ':']);
        if !dynamic && previous_dynamic {
            return Err(error(
                "Static redirects must appear before dynamic redirects",
            ));
        }
        if dynamic {
            dynamic_count += 1;
        } else {
            static_count += 1;
        }
        previous_dynamic = dynamic;
    }
    if static_count + dynamic_count == 0
        || static_count > 2000
        || dynamic_count > 100
        || static_count + dynamic_count > 2100
    {
        return Err(error(
            "Generated redirects exceed static/dynamic limits or contain no declarations",
        ));
    }
    Ok((output, static_count, dynamic_count))
}
