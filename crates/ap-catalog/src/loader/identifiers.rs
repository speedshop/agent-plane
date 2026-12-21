use crate::types::CatalogError;
use serde_json::{Value as JsonValue, json};
use std::path::Path;
use std::process::Command;

pub fn valid_revision_string(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || value.contains("..") {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

pub fn valid_github_owner(owner: &str) -> bool {
    let bytes = owner.as_bytes();
    if bytes.is_empty() || bytes.len() > 39 {
        return false;
    }
    let mut prev_hyphen = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            prev_hyphen = false;
        } else if b == b'-' {
            if i == 0 || i + 1 == bytes.len() || prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else {
            return false;
        }
    }
    true
}

pub fn valid_github_repo(repo: &str) -> bool {
    let bytes = repo.as_bytes();
    if bytes.is_empty() || bytes.len() > 100 || repo == "." || repo == ".." {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn normalize_repository(raw: &str) -> Result<String, CatalogError> {
    let mut cleaned = raw.trim();
    if cleaned.is_empty() {
        return Err(CatalogError::invalid_repository("Repository is required"));
    }
    for prefix in [
        "https://github.com/",
        "http://github.com/",
        "github.com/",
        "git@github.com:",
    ] {
        if cleaned.len() >= prefix.len()
            && cleaned[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            cleaned = &cleaned[prefix.len()..];
            break;
        }
    }
    if cleaned.len() >= 4 && cleaned[cleaned.len() - 4..].eq_ignore_ascii_case(".git") {
        cleaned = &cleaned[..cleaned.len() - 4];
    }

    let parts: Vec<&str> = cleaned.split('/').collect();
    if parts.len() != 2 {
        return Err(CatalogError::invalid_repository(format!(
            "Invalid repository format: {raw}"
        )));
    }
    let (owner, repo) = (parts[0], parts[1]);
    if !valid_github_owner(owner) || !valid_github_repo(repo) {
        return Err(CatalogError::invalid_repository(format!(
            "Invalid repository slug: {raw}"
        )));
    }
    Ok(format!("{owner}/{repo}"))
}

pub fn parse_git_identity(raw: Option<&str>) -> Result<Option<JsonValue>, CatalogError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some(lt) = trimmed.find('<') else {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity must have the form 'Name <email>': {raw:?}"
        )));
    };
    if !trimmed.ends_with('>') {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity must have the form 'Name <email>': {raw:?}"
        )));
    }
    let name = trimmed[..lt].trim();
    let email = &trimmed[lt + 1..trimmed.len() - 1];
    if name.is_empty()
        || name.contains(['<', '>', '\r', '\n', '\0'])
        || email.is_empty()
        || !email.contains('@')
        || email.contains(['<', '>', '\r', '\n', '\0'])
        || email.chars().any(char::is_whitespace)
    {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity must have the form 'Name <email>': {raw:?}"
        )));
    }
    if name.len() > 256 || email.len() > 256 {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity exceeds maximum length: {raw:?}"
        )));
    }
    Ok(Some(json!({ "name": name, "email": email })))
}

pub fn detect_plaintext_secret(raw: &str) -> Option<&'static str> {
    if raw.contains("-----BEGIN ") && raw.contains("PRIVATE KEY-----") {
        return Some("PEM private key");
    }
    for token in raw.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '[' | ']' | '{' | '}')
    }) {
        if let Some(rest) = token.strip_prefix("github_pat_")
            && rest.len() >= 20
            && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Some("GitHub fine-grained PAT");
        }
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            if let Some(rest) = token.strip_prefix(prefix)
                && rest.len() >= 20
                && rest.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Some("GitHub token");
            }
        }
        for prefix in ["sk-ant-", "sk-proj-", "sk-live-", "sk-test-"] {
            if let Some(rest) = token.strip_prefix(prefix)
                && rest.len() >= 16
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Some("API key");
            }
        }
        if let Some(rest) = token.strip_prefix("sk-")
            && rest.len() >= 20
            && rest.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Some("API key");
        }
        if let Some(after_scheme) = token
            .strip_prefix("https://")
            .or_else(|| token.strip_prefix("http://"))
        {
            let authority = after_scheme.split('/').next().unwrap_or("");
            if let Some((userinfo, host)) = authority.split_once('@')
                && !host.is_empty()
                && let Some((user, pass)) = userinfo.split_once(':')
                && !user.is_empty()
                && !pass.is_empty()
            {
                return Some("URL with embedded credentials");
            }
        }
    }
    None
}

pub fn check_revision(
    path: &str,
    git: bool,
    accepted_revisions: &[String],
    candidate: &str,
) -> (bool, bool) {
    let current = accepted_revisions.iter().any(|r| r == candidate);
    if current {
        return (true, false);
    }
    if !git || !valid_revision_string(candidate) {
        return (false, false);
    }
    let exists = git_commit_exists(Path::new(path), candidate);
    (false, exists)
}

pub fn is_git_repo(dir: &Path) -> bool {
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "--git-dir"])
        .output()
        .is_ok_and(|o| o.status.success())
}

pub(super) fn git_resolve_commit(dir: &Path, rev: &str) -> Result<String, CatalogError> {
    let output = Command::new("git")
        .args([
            "-C",
            &dir.to_string_lossy(),
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
        .output()
        .map_err(|_| CatalogError::unknown_revision(format!("Unknown catalog revision: {rev}")))?;
    if !output.status.success() {
        return Err(CatalogError::unknown_revision(format!(
            "Unknown catalog revision: {rev}"
        )));
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.len() != 40 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CatalogError::unknown_revision(format!(
            "Invalid commit SHA for revision: {rev}"
        )));
    }
    Ok(sha)
}

fn git_commit_exists(dir: &Path, rev: &str) -> bool {
    Command::new("git")
        .args([
            "-C",
            &dir.to_string_lossy(),
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}
