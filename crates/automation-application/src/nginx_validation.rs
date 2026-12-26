use crate::Result;
use automation_domain::PolicyError;
fn error(message: &str) -> PolicyError {
    PolicyError(message.into())
}
pub fn paths(config: &str, templates: &str, target: &str, image: &str) -> Result<()> {
    if config.is_empty()
        || [config, templates]
            .iter()
            .any(|p| p.starts_with('/') || p.contains("..") || p.contains(['\n', '\r']))
    {
        return Err(error(
            "Nginx source paths must be nonescaping repository-relative paths",
        ));
    }
    if !target.starts_with('/') || target.contains(['\n', '\r', ':']) {
        return Err(error(
            "Nginx template target must be an absolute container path",
        ));
    }
    if image.is_empty() || image.starts_with('-') || image.contains(['\n', '\r']) {
        return Err(error(
            "Nginx validation image must be nonempty and single-line",
        ));
    }
    Ok(())
}
pub fn variables(value: &str) -> Result<Vec<(String, String)>> {
    let mut result = Vec::new();
    let identifier = regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap();
    for line in value
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| error("Nginx template variable must be KEY=VALUE"))?;
        if !identifier.is_match(key) {
            return Err(error("Invalid nginx template variable identifier"));
        }
        result.push((key.into(), value.into()));
    }
    Ok(result)
}
pub fn render(template: &str, variables: &[(String, String)]) -> String {
    let mut out = String::new();
    let mut offset = 0;
    while let Some(relative) = template[offset..].find('$') {
        let start = offset + relative;
        out.push_str(&template[offset..start]);
        let rest = &template[start + 1..];
        let parsed = if let Some(rest) = rest.strip_prefix('{') {
            rest.find('}').map(|n| (&rest[..n], n + 3))
        } else {
            let n = rest
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                .count();
            if n > 0 {
                Some((&rest[..n], n + 1))
            } else {
                None
            }
        };
        if let Some((name, len)) = parsed.filter(|(name, _)| {
            name.bytes()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        }) {
            if let Some((_, value)) = variables.iter().rev().find(|(key, _)| key == name) {
                out.push_str(value);
            } else {
                out.push_str(&template[start..start + len]);
            }
            offset = start + len;
        } else {
            out.push('$');
            offset = start + 1;
        }
    }
    out.push_str(&template[offset..]);
    out
}
