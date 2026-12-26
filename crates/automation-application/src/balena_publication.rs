use crate::{CommandOutput, Result};
use automation_domain::PolicyError;
use regex::Regex;
use serde_json::Value;
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn preflight(
    token: &str,
    fleet: &str,
    source: &str,
    host: &str,
    version: &str,
    flags: [&str; 4],
) -> Result<()> {
    for value in [token, fleet, host, version] {
        if value.is_empty() || value.contains(['\n', '\r', '\t']) {
            return Err(error(
                "Balena required values must be nonempty and single-line",
            ));
        }
    }
    if !Regex::new(r"^[a-z0-9]([a-z0-9_-]*[a-z0-9])?/[a-z0-9]([a-z0-9_-]*[a-z0-9])?$")
        .unwrap()
        .is_match(fleet)
    {
        return Err(error("Invalid Balena namespace/fleet slug"));
    }
    if !Regex::new(r"^v[0-9]+\.[0-9]+\.[0-9]+([.+-][A-Za-z0-9._-]+)?$")
        .unwrap()
        .is_match(version)
    {
        return Err(error("Invalid pinned Balena CLI v-prefixed release tag"));
    }
    if !Regex::new(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
        .unwrap()
        .is_match(host)
        || host.contains("..")
    {
        return Err(error(
            "Balena backend must be a DNS hostname without scheme, path or credentials",
        ));
    }
    if source.starts_with('/') || source.contains("..") || source.contains(['\r', '\n', '\\']) {
        return Err(error("Balena source must stay relative to the workspace"));
    }
    for flag in flags {
        crate::delivery_files::boolean(flag)?;
    }
    Ok(())
}
pub fn asset(version: &str, os: &str, arch: &str) -> Result<String> {
    preflight(
        "validation",
        "validation/fleet",
        ".",
        "balena-cloud.com",
        version,
        ["true"; 4],
    )?;
    let os = match os {
        "linux" => "linux",
        "macos" => "macOS",
        _ => return Err(error("Unsupported Balena CLI operating system")),
    };
    let arch = match arch {
        "x86_64" | "amd64" => "x64",
        "aarch64" | "arm64" => "arm64",
        _ => return Err(error("Unsupported Balena CLI architecture")),
    };
    Ok(format!(
        "balena-cli-{version}-{os}-{arch}-standalone.tar.gz"
    ))
}
pub fn asset_digest(body: &Value, name: &str) -> Result<String> {
    let digest = body["assets"]
        .as_array()
        .and_then(|assets| assets.iter().find(|a| a["name"] == name))
        .and_then(|a| a["digest"].as_str())
        .and_then(|s| s.strip_prefix("sha256:"))
        .unwrap_or("");
    if !Regex::new(r"^[0-9a-f]{64}$").unwrap().is_match(digest) {
        return Err(error(
            "Balena release-asset digest is Not Assessed; refusing unverified executable installation",
        ));
    }
    Ok(digest.into())
}
pub fn cache_query(fleet: &str, sha: &str) -> Result<String> {
    if !Regex::new(r"^[0-9a-f]{40,64}$").unwrap().is_match(sha) {
        return Err(error(
            "Balena publication requires an immutable Git commit SHA",
        ));
    }
    preflight(
        "validation",
        fleet,
        ".",
        "balena-cloud.com",
        "v24.1.4",
        ["true"; 4],
    )?;
    Ok(format!(
        "belongs_to__application/any(a:a/slug eq '{fleet}') and status eq 'success' and release_tag/any(rt:rt/tag_key eq 'balena-ci-commit-sha' and rt/value eq '{sha}')"
    ))
}
pub struct Options {
    pub fleet: String,
    pub source: String,
    pub sha: String,
    pub cache: bool,
    pub layer_cache: bool,
    pub debug: bool,
    pub finalize: bool,
}
pub trait Publisher {
    fn cached(&self, fleet: &str, sha: &str) -> Result<Option<Value>>;
    fn command(&self, args: &[String]) -> Result<CommandOutput>;
    fn note(&self, message: &str);
}
pub struct Publication {
    pub release_id: String,
    pub cache_hit: bool,
    pub exit_code: u8,
}
pub fn release_id(log: &str) -> String {
    let text = Regex::new("\u{1b}\\[[0-9;?]*[A-Za-z]")
        .unwrap()
        .replace_all(log, "");
    let inline = Regex::new(r"Release: .{32} \(id: ([0-9]+)\)").unwrap();
    if let Some(c) = inline.captures_iter(&text).last() {
        return c[1].into();
    }
    Regex::new(r"Release ID:\s*([0-9]+)")
        .unwrap()
        .captures_iter(&text)
        .last()
        .map_or_else(String::new, |c| c[1].into())
}
pub fn publish(port: &impl Publisher, o: &Options) -> Result<Publication> {
    cache_query(&o.fleet, &o.sha)?;
    if o.cache {
        match port.cached(&o.fleet,&o.sha){
            Ok(Some(cached))=>{
                let id=cached["id"].as_u64().filter(|v|*v>0).ok_or_else(||error("Cached Balena release ID is not a positive integer"))?.to_string();
                let final_release=cached["is_final"].as_bool().ok_or_else(||error("Cached Balena release finality is Not Assessed"))?;
                let exit_code=if o.finalize&&!final_release{let r=port.command(&["release".into(),"finalize".into(),id.clone()])?;if r.success{0}else{r.exit_code.and_then(|n|u8::try_from(n).ok()).filter(|n|*n>0).unwrap_or(1)}}else{0};
                return Ok(Publication{release_id:id,cache_hit:true,exit_code});
            }
            Ok(None)=>{},
            Err(_)=>port.note("Balena cache lookup Not Assessed; preserving caller-authorized new-push fallback, not claiming cache absence."),
        }
    }
    let mut args = vec![
        "push".into(),
        o.fleet.clone(),
        "--source".into(),
        o.source.clone(),
        "--release-tag".into(),
        "balena-ci-commit-sha".into(),
        o.sha.clone(),
    ];
    if !o.finalize {
        args.push("--draft".into());
    }
    if !o.layer_cache {
        args.push("--nocache".into());
    }
    if o.debug {
        args.push("--debug".into());
    }
    let result = port.command(&args)?;
    let id = if result.success {
        release_id(&format!("{}\n{}", result.stdout, result.stderr))
    } else {
        String::new()
    };
    let exit_code = if !result.success {
        result
            .exit_code
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| *n > 0)
            .unwrap_or(1)
    } else if id.is_empty() {
        port.note("Balena push acknowledged but release identity Not Assessed; inspect before retry. No automatic retry.");
        1
    } else {
        0
    };
    Ok(Publication {
        release_id: id,
        cache_hit: false,
        exit_code,
    })
}
