use crate::{Command, CommandOutput, CommandRunner, Result};
use automation_domain::PolicyError;
use serde_json::Value;
use sha2::{Digest, Sha256};
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub trait RetryClock: CommandRunner {
    fn wait(&self, seconds: u64) -> Result<()>;
}
pub struct Options {
    pub image: String,
    pub version: String,
    pub tags: Vec<String>,
    pub digests: Vec<String>,
    pub attempts: u64,
    pub delay: u64,
    pub inspect: bool,
}
#[allow(clippy::too_many_arguments)]
pub fn options(
    image: &str,
    version: &str,
    latest: &str,
    extra: &str,
    attempts: &str,
    delay: &str,
    inspect: &str,
    digests: Vec<String>,
) -> Result<Options> {
    if image.is_empty() || image.starts_with('-') || image.chars().any(char::is_whitespace) {
        return Err(error(
            "Image reference must be nonempty, non-option and whitespace-free",
        ));
    }
    let tag = regex::Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$").unwrap();
    if !tag.is_match(version) {
        return Err(error("Invalid Docker version tag"));
    }
    if digests.is_empty()
        || digests.len() > 1024
        || digests
            .iter()
            .any(|s| !regex::Regex::new(r"^[0-9a-f]{64}$").unwrap().is_match(s))
    {
        return Err(error(
            "Digest inventory must contain 1..1024 lowercase SHA-256 filenames",
        ));
    }
    let mut tags = vec![version.to_owned()];
    if crate::delivery_files::boolean(latest)? && version != "latest" {
        tags.push("latest".into());
    }
    for value in extra
        .lines()
        .map(str::trim)
        .filter(|v| !v.is_empty() && !v.starts_with('#'))
    {
        if !tag.is_match(value) {
            return Err(error("Invalid extra Docker tag"));
        }
        if !tags.iter().any(|t| t == value) {
            tags.push(value.into());
        }
    }
    Ok(Options {
        image: image.into(),
        version: version.into(),
        tags,
        digests,
        attempts: crate::scanner_admission::bounded_integer(attempts, 1, 10)?,
        delay: crate::scanner_admission::bounded_integer(delay, 1, 300)?,
        inspect: crate::delivery_files::boolean(inspect)?,
    })
}
pub fn descriptor_bytes(document: &Value) -> Result<u64> {
    fn size(value: &Value) -> Result<u64> {
        if value.is_null() {
            Ok(0)
        } else {
            value
                .as_u64()
                .ok_or_else(|| error("Image descriptor size is not a nonnegative integer"))
        }
    }
    let mut total = size(&document["config"]["size"])?;
    if let Some(layers) = document.get("layers") {
        for layer in layers
            .as_array()
            .ok_or_else(|| error("Malformed image layer descriptors"))?
        {
            total = total
                .checked_add(size(&layer["size"])?)
                .ok_or_else(|| error("Image descriptor size overflow"))?;
        }
    }
    Ok(total)
}
#[derive(Default)]
pub struct Metrics {
    pub digest: String,
    pub rows: Vec<(String, u64, String)>,
    pub total: Option<u64>,
}
pub struct Publication {
    pub metrics: Metrics,
    pub warning: bool,
}
fn run(port: &impl CommandRunner, args: Vec<String>) -> Result<CommandOutput> {
    port.run(&Command::Argv(args), "Fixed Docker CLI")
}
fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|v| (*v).into()).collect()
}
fn inspect(port: &impl CommandRunner, flags: &[&str], reference: &str) -> Result<CommandOutput> {
    let mut a = strings(&["docker", "buildx", "imagetools", "inspect"]);
    a.extend(flags.iter().map(|s| (*s).to_owned()));
    a.push(reference.into());
    run(port, a)
}
fn sha_digest(value: &str) -> bool {
    regex::Regex::new(r"^sha256:[0-9a-f]{64}$")
        .unwrap()
        .is_match(value)
}
fn probe(port: &impl CommandRunner, o: &Options) -> Result<Metrics> {
    let reference = format!("{}:{}", o.image, o.version);
    let raw = inspect(port, &["--raw"], &reference)?;
    if !raw.success {
        return Err(error("Published image metrics Not Assessed"));
    }
    let text = raw.stdout.trim_end_matches('\n');
    let document: Value = serde_json::from_str(text)
        .map_err(|_| error("Published image manifest is not valid JSON"))?;
    let canonical = inspect(port, &["--format", "{{.Manifest.Digest}}"], &reference)?;
    let digest = if canonical.success {
        canonical
            .stdout
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    } else {
        format!(
            "sha256:{}",
            Sha256::digest(text.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    };
    if !sha_digest(&digest) {
        return Err(error("Published image digest Not Assessed"));
    }
    let mut metrics = Metrics {
        digest,
        ..Metrics::default()
    };
    let mut total = 0u64;
    let architecture = regex::Regex::new(r"^[a-z0-9_]+(/[a-z0-9_]+)?$").unwrap();
    if let Some(manifests) = document.get("manifests") {
        for item in manifests
            .as_array()
            .ok_or_else(|| error("Malformed OCI index descriptors"))?
        {
            if item["platform"]["os"] == "unknown" {
                continue;
            }
            let mut arch = item["platform"]["architecture"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            if let Some(variant) = item["platform"]["variant"]
                .as_str()
                .filter(|v| !v.is_empty())
            {
                arch.push('/');
                arch.push_str(variant);
            }
            if !architecture.is_match(&arch) {
                return Err(error("Malformed image architecture"));
            }
            let child = item["digest"]
                .as_str()
                .filter(|v| sha_digest(v))
                .ok_or_else(|| error("Malformed OCI child digest"))?;
            let raw = inspect(port, &["--raw"], &format!("{}@{child}", o.image))?;
            if !raw.success {
                return Err(error(
                    "Child image size Not Assessed; do not report a fabricated zero",
                ));
            }
            let value: Value = serde_json::from_str(&raw.stdout)
                .map_err(|_| error("Malformed child image manifest"))?;
            let bytes = descriptor_bytes(&value)?;
            total = total
                .checked_add(bytes)
                .ok_or_else(|| error("Image total size overflow"))?;
            metrics.rows.push((arch, bytes, child.into()));
        }
        if metrics.rows.is_empty() {
            return Err(error("No assessed image architecture descriptors"));
        }
    } else {
        let bytes = descriptor_bytes(&document)?;
        total = bytes;
        let arch = document["config"]["architecture"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        if arch.contains(['\r', '\n', '\t']) {
            return Err(error("Malformed single-image architecture"));
        }
        metrics.rows.push((arch, bytes, metrics.digest.clone()));
    }
    metrics.total = Some(total);
    Ok(metrics)
}
pub fn publish(port: &impl RetryClock, o: &Options) -> Result<Publication> {
    let mut args = strings(&["docker", "buildx", "imagetools", "create"]);
    for tag in &o.tags {
        args.push("--tag".into());
        args.push(format!("{}:{tag}", o.image));
    }
    args.extend(o.digests.iter().map(|s| format!("{}@sha256:{s}", o.image)));
    let mut acknowledged = false;
    for attempt in 1..=o.attempts {
        if run(port, args.clone())?.success {
            acknowledged = true;
            break;
        }
        if attempt < o.attempts {
            port.wait(o.delay)?;
        }
    }
    if !acknowledged {
        return Err(error(
            "Docker manifest publication budget exhausted; inspect before retry",
        ));
    }
    if o.inspect && !inspect(port, &[], &format!("{}:{}", o.image, o.version))?.success {
        return Err(error(
            "Manifest was published but the required inspection failed",
        ));
    }
    match probe(port, o) {
        Ok(metrics) => Ok(Publication {
            metrics,
            warning: false,
        }),
        Err(_) => Ok(Publication {
            metrics: Metrics::default(),
            warning: true,
        }),
    }
}
