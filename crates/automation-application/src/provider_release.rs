use crate::{JsonHttp, Result};
use automation_domain::PolicyError;
use regex::Regex;
use serde_json::json;
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn require_token(token: &str) -> Result<()> {
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return Err(error(
            "A nonempty provider token without whitespace is required",
        ));
    }
    Ok(())
}
pub fn cloudflare_id(value: &str, fallback: &str, kind: &str) -> Result<String> {
    if !Regex::new(r"^[a-z][a-z-]{0,31}$").unwrap().is_match(kind) {
        return Err(error(
            "Cloudflare ID kind must be lowercase letters/hyphens, 1..32 chars",
        ));
    }
    let value = if value.is_empty() { fallback } else { value };
    let value = value
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    if !Regex::new(r"^[0-9a-f]{32}$").unwrap().is_match(&value) {
        return Err(error(
            "Cloudflare ID must be a 32-character lowercase hex identifier",
        ));
    }
    Ok(value)
}
pub fn project_exists(http: &impl JsonHttp, account: &str, project: &str) -> Result<String> {
    let account = cloudflare_id(account, "", "account")?;
    let project = project
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    if !Regex::new(r"^[a-z0-9]([a-z0-9-]{0,56}[a-z0-9])?$")
        .unwrap()
        .is_match(&project)
    {
        return Err(error("Invalid Cloudflare Pages project name"));
    }
    let response = http.request(
        "GET",
        &format!("/client/v4/accounts/{account}/pages/projects/{project}"),
        None,
    )?;
    match response.status {
        200 => {}
        404 => {
            return Err(error(
                "Cloudflare Pages project not found; create it through the separately approved owner before delivery",
            ));
        }
        401 | 403 => {
            return Err(error(
                "Cloudflare token rejected; Account Cloudflare Pages Read is required",
            ));
        }
        status => {
            return Err(PolicyError(format!(
                "Unexpected HTTP {status} checking existing Cloudflare project"
            )));
        }
    }
    if response.body["success"] != true {
        return Err(error(
            "Cloudflare project lookup did not acknowledge success",
        ));
    }
    let result = &response.body["result"];
    if !result.is_null() && !result.is_object() {
        return Err(error("Malformed Cloudflare project result"));
    }
    let branch = result["production_branch"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_owned();
    if branch.contains(['\n', '\r']) {
        return Err(error("Cloudflare production branch is not single-line"));
    }
    Ok(branch)
}
pub fn zone_candidates(site: &str) -> Result<Vec<String>> {
    let host = site
        .split_once("://")
        .map_or(site, |(_, v)| v)
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    if !Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
        .unwrap()
        .is_match(host)
    {
        return Err(error("Derived Cloudflare hostname is not a valid domain"));
    }
    let labels = host.split('.').collect::<Vec<_>>();
    Ok((0..labels.len() - 1)
        .map(|i| labels[i..].join("."))
        .collect())
}
pub struct Purge {
    pub zone_id: String,
    pub purged: bool,
    pub http_code: u16,
}
pub fn purge(http: &impl JsonHttp, zone: &str, fallback: &str, site: &str) -> Result<Purge> {
    let verify = http.request("GET", "/client/v4/user/tokens/verify", None)?;
    if verify.status != 200
        || verify.body["success"] != true
        || verify.body["result"]["status"] != "active"
    {
        return Err(error(
            "Cloudflare token lifecycle is inactive or Not Assessed; no purge attempted",
        ));
    }
    let explicit = if zone.is_empty() { fallback } else { zone }.trim();
    let zone_id = if !explicit.is_empty() {
        cloudflare_id(explicit, "", "zone")?
    } else {
        let mut found = None;
        for candidate in zone_candidates(site.trim())? {
            let response = http.request(
                "GET",
                &format!("/client/v4/zones?name={candidate}&status=active"),
                None,
            )?;
            if response.status != 200 || response.body["success"] != true {
                return Err(error(
                    "Cloudflare zone lookup failed; Zone Read is required for automatic resolution",
                ));
            }
            let zones = response.body["result"]
                .as_array()
                .ok_or_else(|| error("Malformed Cloudflare zone inventory"))?;
            if let Some(zone) = zones.first() {
                if zone.get("name").is_some_and(|v| v != &candidate) {
                    return Err(error(
                        "Cloudflare returned a different zone than the requested candidate",
                    ));
                }
                found = Some(cloudflare_id(
                    zone["id"].as_str().unwrap_or(""),
                    "",
                    "zone",
                )?);
                break;
            }
        }
        found.ok_or_else(|| {
            error("No active Cloudflare zone matched the supplied hostname suffixes")
        })?
    };
    let response = http.request(
        "POST",
        &format!("/client/v4/zones/{zone_id}/purge_cache"),
        Some(&json!({"purge_everything":true})),
    )?;
    Ok(Purge {
        zone_id,
        purged: response.status == 200 && response.body["success"] == true,
        http_code: response.status,
    })
}
pub fn short_description(value: &str) -> String {
    if value.chars().count() > 100 {
        value.chars().take(99).collect::<String>() + "…"
    } else {
        value.to_owned()
    }
}
pub fn dockerhub_preflight(
    repo: &str,
    user: &str,
    password: &str,
    readme: &str,
    url_completion: &str,
) -> Result<()> {
    for value in [repo, user, password] {
        if value.is_empty() || value.contains(['\n', '\r', '\t', ' ']) {
            return Err(error(
                "Docker Hub repository and credentials must be nonempty and single-line without whitespace",
            ));
        }
    }
    if !Regex::new(r"^[a-z0-9]+([._-][a-z0-9]+)*/[a-z0-9]+([._-][a-z0-9]+)*$")
        .unwrap()
        .is_match(repo)
    {
        return Err(error("Invalid Docker Hub namespace/repository"));
    }
    if readme.is_empty()
        || readme.starts_with('/')
        || readme.contains("..")
        || readme.contains('\\')
    {
        return Err(error(
            "Docker Hub README must be repository-relative without traversal",
        ));
    }
    crate::delivery_files::boolean(url_completion)?;
    Ok(())
}
pub struct Description {
    pub body: String,
    pub trimmed: bool,
    pub reason: &'static str,
    pub original_size: usize,
}
pub fn dockerhub_readme(readme: &str, permalink: &str) -> Result<Description> {
    const LIMIT: usize = 25_000;
    let marker = "<!-- DOCKERHUB_DESCRIPTION_END -->";
    if !readme.contains(marker) && readme.len() <= LIMIT {
        return Ok(Description {
            body: readme.into(),
            trimmed: false,
            reason: "passthrough",
            original_size: readme.len(),
        });
    }
    let footer = format!(
        "\n\n---\n\n_The description above is a condensed version. View the full README on GitHub: {permalink}_\n"
    );
    let budget = LIMIT
        .checked_sub(footer.len())
        .ok_or_else(|| error("Docker Hub permalink footer exceeds description limit"))?;
    let (mut body, reason) = if readme.contains(marker) {
        let mut body = String::new();
        for line in readme.split_inclusive('\n') {
            if line.contains(marker) {
                break;
            }
            body.push_str(line);
        }
        (body, "marker")
    } else {
        let heading = Regex::new(r"^##\s").unwrap();
        let mut offset = 0;
        let mut cut = None;
        for line in readme.split_inclusive('\n') {
            if offset <= budget && heading.is_match(line) {
                cut = Some(offset);
            }
            offset += line.len();
        }
        let mut cut = cut.unwrap_or(budget.min(readme.len()));
        while !readme.is_char_boundary(cut) {
            cut -= 1;
        }
        (readme[..cut].to_owned(), "auto-section")
    };
    body.push_str(&footer);
    if body.len() > LIMIT {
        return Err(error(
            "Marker-selected Docker Hub description remains oversized; move the marker earlier",
        ));
    }
    Ok(Description {
        body,
        trimmed: true,
        reason,
        original_size: readme.len(),
    })
}
