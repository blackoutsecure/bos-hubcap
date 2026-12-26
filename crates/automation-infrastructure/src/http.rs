use automation_application::{HttpResponse, JsonHttp, Result};
use automation_domain::PolicyError;
use reqwest::{
    blocking::Client,
    header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT},
    redirect::Policy,
};
use serde_json::Value;
use std::{io::Read, time::Duration};
/// Unauthenticated fixed-release binary download. Authorization is never
/// attached or forwarded across the bounded GitHub release-CDN redirects.
pub fn download_release_asset(url: &str, dest: &std::path::Path) -> crate::error::Result<()> {
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .build()?;
    let mut url = url::Url::parse(url)?;
    for _ in 0..6 {
        if url.scheme() != "https"
            || ![
                "github.com",
                "release-assets.githubusercontent.com",
                "objects.githubusercontent.com",
                "github-releases.githubusercontent.com",
            ]
            .contains(&url.host_str().unwrap_or(""))
        {
            crate::error::bail!("Release asset redirect left fixed HTTPS release hosts");
        }
        let response = client
            .get(url.clone())
            .header(USER_AGENT, "bos-automation")
            .send()
            .map_err(|_| {
                crate::error::message!("Release asset download failed; no executable installed")
            })?;
        if response.status().is_redirection() {
            let next = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| crate::error::message!("Malformed release redirect"))?;
            url = url.join(next)?;
            continue;
        }
        if !response.status().is_success() {
            crate::error::bail!(
                "Release asset download rejected (HTTP {})",
                response.status().as_u16()
            );
        }
        const LIMIT: u64 = 256 * 1024 * 1024;
        if response.content_length().is_some_and(|n| n > LIMIT) {
            crate::error::bail!("Release asset exceeds 256 MiB budget");
        }
        let n = std::io::copy(
            &mut response.take(LIMIT + 1),
            &mut std::fs::File::create(dest)?,
        )?;
        if n > LIMIT {
            crate::error::bail!("Release asset exceeds 256 MiB budget");
        }
        return Ok(());
    }
    crate::error::bail!("Release asset redirect budget exhausted")
}

/// Never derive Debug: credentials stay in sensitive HeaderValue instances.
pub struct Github {
    client: Client,
    base: url::Url,
}
impl Github {
    pub fn new(token: &str) -> Result<Self> {
        Self::with_base("https://api.github.com/", token)
    }
    /// Explicit adapter construction for isolated local HTTP protocol tests.
    /// The production CLI never accepts an upstream URL override.
    pub fn with_base(base: &str, token: &str) -> Result<Self> {
        Self::service(base, token, true)
    }
    pub fn cloudflare(token: &str) -> Result<Self> {
        Self::service("https://api.cloudflare.com/", token, false)
    }
    pub fn models(token: &str) -> Result<Self> {
        Self::service("https://models.github.ai/", token, true)
    }
    pub fn balena(host: &str, token: &str) -> Result<Self> {
        automation_application::balena_publication::preflight(
            "validation",
            "validation/fleet",
            ".",
            host,
            "v24.1.4",
            ["true"; 4],
        )?;
        Self::service(&format!("https://api.{host}/"), token, false)
    }
    fn service(base: &str, token: &str, github: bool) -> Result<Self> {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static(if github {
                "application/vnd.github+json"
            } else {
                "application/json"
            }),
        );
        headers.insert(USER_AGENT, HeaderValue::from_static("bos-automation"));
        if github {
            headers.insert(
                "X-GitHub-Api-Version",
                HeaderValue::from_static("2022-11-28"),
            );
        }
        if !token.is_empty() {
            let mut auth = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| PolicyError("Invalid credential encoding".into()))?;
            auth.set_sensitive(true);
            headers.insert(AUTHORIZATION, auth);
        }
        let base =
            url::Url::parse(base).map_err(|_| PolicyError("Invalid upstream origin".into()))?;
        if base.scheme() != "https"
            && !(base.scheme() == "http" && base.host_str() == Some("127.0.0.1"))
        {
            return Err(PolicyError(
                "Upstream requires HTTPS (IPv4 loopback fixtures only)".into(),
            ));
        }
        let client = Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| PolicyError("HTTP adapter unavailable".into()))?;
        Ok(Self { client, base })
    }
}
impl JsonHttp for Github {
    fn request(&self, method: &str, path: &str, payload: Option<&Value>) -> Result<HttpResponse> {
        if !path.starts_with('/') || path.starts_with("//") || path.contains(['\r', '\n', '\\']) {
            return Err(PolicyError("Invalid API path".into()));
        }
        let url = self
            .base
            .join(path)
            .map_err(|_| PolicyError("Invalid API path".into()))?;
        if url.origin() != self.base.origin() {
            return Err(PolicyError("API origin changed".into()));
        }
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| PolicyError("Invalid HTTP method".into()))?;
        let mut request = self.client.request(method, url);
        if let Some(payload) = payload {
            request = request.json(payload);
        }
        let response = request.send().map_err(|_| {
            PolicyError("Provider API transport failed; outcome may be unknown".into())
        })?;
        let status = response.status().as_u16();
        let mut bytes = vec![];
        response
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| PolicyError("Unable to read bounded API response".into()))?;
        if bytes.len() > 8 * 1024 * 1024 {
            return Err(PolicyError("API response exceeds size limit".into()));
        }
        if (300..400).contains(&status) {
            return Err(PolicyError("Provider API redirect denied".into()));
        }
        let body = if bytes.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(&bytes).map_err(|_| {
                PolicyError(format!(
                    "Provider API response was not JSON (HTTP {status})"
                ))
            })?
        };
        Ok(HttpResponse { status, body })
    }
}
pub fn success(response: HttpResponse) -> Result<Value> {
    if !(200..300).contains(&response.status) {
        return Err(PolicyError(format!(
            "GitHub API rejected operation (HTTP {})",
            response.status
        )));
    }
    Ok(response.body)
}
pub fn segment(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}
