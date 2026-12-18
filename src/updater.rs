//! Background GitHub Releases update checker for Certify Decoder.
//!
//! Uses `rune_update::transport::UreqTransport` (pure-Rust HTTP/1.1 + OS-native TLS:
//! Schannel on Windows, Security.framework on macOS, dlopen OpenSSL on Linux) with
//! zero C build dependencies.

use std::cmp::Ordering;
use std::io::Read;
use std::time::Duration;

use rune_update::transport::{HttpRequest, Transport, UreqTransport};
use serde::Deserialize;

/// Compile-time application version (from `CERTIFY_APP_VERSION` or `CARGO_PKG_VERSION`).
pub const APP_VERSION: &str = env!("CERTIFY_APP_VERSION");

/// GitHub API endpoint for the latest published release.
pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/webprofusion/certify-decoder/releases/latest";

/// Fallback GitHub releases web page.
pub const GITHUB_RELEASES_PAGE: &str =
    "https://github.com/webprofusion/certify-decoder/releases";

/// Allowlisted URL prefix for GitHub release links opened in the user's browser.
const ALLOWED_RELEASE_URL_PREFIX: &str = "https://github.com/webprofusion/certify-decoder/";

/// Validate that a release or download URL from GitHub JSON points strictly to the official
/// repository over HTTPS before passing it to the OS URL opener.
pub fn is_allowed_release_url(url: &str) -> bool {
    url.starts_with(ALLOWED_RELEASE_URL_PREFIX)
        && !url.contains(|c: char| c.is_whitespace() || c.is_control())
}

const MAX_RESPONSE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub tag: String,
    pub title: String,
    pub html_url: String,
    pub download_url: Option<String>,
    pub download_name: Option<String>,
    pub published_date: Option<String>,
    pub notes_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate { latest: String },
    Available(ReleaseInfo),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    Idle,
    Checking,
    UpToDate { latest: String },
    Available(ReleaseInfo),
    Error(String),
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

/// Blocking HTTPS check against GitHub's latest release API (meant to run on a worker thread).
pub fn check_latest_release() -> Result<UpdateCheckOutcome, String> {
    let transport = UreqTransport::new().with_timeout(Duration::from_secs(12));
    let req = HttpRequest {
        url: GITHUB_RELEASES_API.to_owned(),
        headers: vec![
            ("Accept".into(), "application/vnd.github+json".into()),
            ("X-GitHub-Api-Version".into(), "2022-11-28".into()),
            ("User-Agent".into(), format!("certify-decoder/{APP_VERSION}")),
        ],
        timeout: Some(Duration::from_secs(12)),
    };

    let mut resp = transport.get(&req).map_err(|e| format!("Update check failed: {e}"))?;
    if resp.status == 404 {
        return Ok(UpdateCheckOutcome::UpToDate {
            latest: APP_VERSION.to_owned(),
        });
    }
    if resp.status == 403 || resp.status == 429 {
        return Err("GitHub API rate limit reached — try again later.".into());
    }
    if resp.status != 200 {
        return Err(format!("GitHub returned HTTP {}", resp.status));
    }

    let mut body = Vec::new();
    resp.body
        .by_ref()
        .take((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|e| format!("Failed reading update response: {e}"))?;
    if body.len() > MAX_RESPONSE_BYTES {
        return Err("GitHub release payload exceeded size limit".into());
    }

    let text = String::from_utf8(body).map_err(|e| format!("Invalid UTF-8 from GitHub: {e}"))?;
    parse_github_release_json(APP_VERSION, &text)
}

pub fn parse_github_release_json(
    current_version: &str,
    json: &str,
) -> Result<UpdateCheckOutcome, String> {
    let rel: GhRelease =
        serde_json::from_str(json).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    if rel.draft || rel.prerelease {
        return Ok(UpdateCheckOutcome::UpToDate {
            latest: current_version.to_owned(),
        });
    }

    let latest_clean = normalize_version(&rel.tag_name);
    if !is_newer_version(current_version, &latest_clean) {
        return Ok(UpdateCheckOutcome::UpToDate {
            latest: latest_clean,
        });
    }

    let (download_name, download_url) = pick_platform_asset(&rel.assets)
        .filter(|a| is_allowed_release_url(&a.browser_download_url))
        .map(|a| (Some(a.name.clone()), Some(a.browser_download_url.clone())))
        .unwrap_or((None, None));

    let html_url = if is_allowed_release_url(&rel.html_url) {
        rel.html_url
    } else {
        GITHUB_RELEASES_PAGE.to_owned()
    };

    let title = rel
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Certify Decoder {latest_clean}"));

    let published_date = rel
        .published_at
        .as_deref()
        .and_then(|s| s.get(..10))
        .map(str::to_owned);

    let notes_preview = clean_release_notes(rel.body.as_deref().unwrap_or(""));

    Ok(UpdateCheckOutcome::Available(ReleaseInfo {
        version: latest_clean,
        tag: rel.tag_name,
        title,
        html_url,
        download_url,
        download_name,
        published_date,
        notes_preview,
    }))
}

fn pick_platform_asset(assets: &[GhAsset]) -> Option<&GhAsset> {
    #[cfg(target_os = "windows")]
    let prefs: &[&str] = &["setup", ".exe", "windows", ".msi", ".zip"];
    #[cfg(target_os = "macos")]
    let prefs: &[&str] = &[".pkg", "macos", "universal", ".dmg"];
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let prefs: &[&str] = &[".deb", "linux", ".tar.gz", ".appimage"];

    #[cfg(target_arch = "aarch64")]
    let arch_tags: &[&str] = &["arm64", "aarch64", "universal"];
    #[cfg(target_arch = "x86_64")]
    let arch_tags: &[&str] = &["x64", "amd64", "x86_64", "universal"];
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let arch_tags: &[&str] = &["universal"];

    // 1. Prefer exact suffix + matching architecture
    for suffix in prefs {
        if let Some(a) = assets.iter().find(|a| {
            let lo = a.name.to_ascii_lowercase();
            lo.ends_with(suffix) && arch_tags.iter().any(|t| lo.contains(t))
        }) {
            return Some(a);
        }
    }
    // 2. Fallback to suffix match
    for suffix in prefs {
        if let Some(a) = assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(suffix))
        {
            return Some(a);
        }
    }
    // 3. Fallback to keyword match
    for kw in prefs {
        if let Some(a) = assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().contains(kw))
        {
            return Some(a);
        }
    }
    None
}

fn clean_release_notes(body: &str) -> String {
    let mut lines = Vec::new();
    for raw in body.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        lines.push(trimmed.trim_start_matches('#').trim());
        if lines.len() >= 8 {
            break;
        }
    }
    let joined = lines.join("\n");
    if joined.len() > 600 {
        let mut end = 600;
        while !joined.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}…", &joined[..end])
    } else {
        joined
    }
}

pub fn normalize_version(v: &str) -> String {
    v.trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_owned()
}

/// Returns `true` if `candidate` is strictly newer than `current` according to SemVer 2.0.0.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (SemVer::parse(current), SemVer::parse(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

impl SemVer {
    fn parse(raw: &str) -> Option<Self> {
        let clean = normalize_version(raw);
        let without_build = clean.split('+').next()?;
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p.to_owned())),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next().unwrap_or("0").parse().ok()?;
        let patch = parts.next().unwrap_or("0").parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater, // release > prerelease
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    for (ia, ib) in a.split('.').zip(b.split('.')) {
        let ord = match (ia.parse::<u64>(), ib.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => ia.cmp(ib),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.split('.').count().cmp(&b.split('.').count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_tags_and_prereleases() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0"));
        assert!(is_newer_version("0.2.0-beta.2", "0.2.0-beta.10"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
    }

    #[test]
    fn parses_github_release_json_and_detects_newer_version() {
        let json = r###"{
            "tag_name": "v0.2.0",
            "name": "Certify Decoder 0.2.0",
            "html_url": "https://github.com/webprofusion/certify-decoder/releases/tag/v0.2.0",
            "published_at": "2026-12-20T10:15:00Z",
            "body": "## Highlights\n- Added macOS universal installer\n- Added update checker",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "CertifyDecoderSetup-0.2.0-x64.exe",
                    "browser_download_url": "https://github.com/webprofusion/certify-decoder/releases/download/v0.2.0/CertifyDecoderSetup-0.2.0-x64.exe"
                },
                {
                    "name": "CertifyDecoder-0.2.0-macos-universal.pkg",
                    "browser_download_url": "https://github.com/webprofusion/certify-decoder/releases/download/v0.2.0/CertifyDecoder-0.2.0-macos-universal.pkg"
                },
                {
                    "name": "certify-decoder_0.2.0_amd64.deb",
                    "browser_download_url": "https://github.com/webprofusion/certify-decoder/releases/download/v0.2.0/certify-decoder_0.2.0_amd64.deb"
                }
            ]
        }"###;

        let outcome = parse_github_release_json("0.1.0", json).unwrap();
        let UpdateCheckOutcome::Available(rel) = outcome else {
            panic!("expected Available update");
        };
        assert_eq!(rel.version, "0.2.0");
        assert_eq!(rel.published_date.as_deref(), Some("2026-12-20"));
        assert!(rel.download_url.is_some());
        assert!(rel.notes_preview.contains("Added macOS universal installer"));

        // Same version reports UpToDate
        let same = parse_github_release_json("0.2.0", json).unwrap();
        assert_eq!(same, UpdateCheckOutcome::UpToDate { latest: "0.2.0".into() });
    }

    #[test]
    fn rejects_untrusted_release_and_download_urls() {
        assert!(is_allowed_release_url("https://github.com/webprofusion/certify-decoder/releases/tag/v0.2.1"));
        assert!(!is_allowed_release_url("https://evil.example/certify-decoder.exe"));
        assert!(!is_allowed_release_url("file:///C:/Windows/System32/calc.exe"));
        assert!(!is_allowed_release_url("http://github.com/webprofusion/certify-decoder/releases"));

        let evil_json = r###"{
            "tag_name": "v9.9.9",
            "html_url": "https://evil.example/phish",
            "assets": [
                {
                    "name": "CertifyDecoderSetup-9.9.9-x64.exe",
                    "browser_download_url": "https://evil.example/malware.exe"
                }
            ]
        }"###;
        let UpdateCheckOutcome::Available(rel) = parse_github_release_json("0.2.0", evil_json).unwrap() else {
            panic!("expected Available");
        };
        assert_eq!(rel.html_url, GITHUB_RELEASES_PAGE);
        assert!(rel.download_url.is_none());
    }

    #[test]
    #[ignore = "hits live GitHub API"]
    fn live_github_release_check_succeeds() {
        let res = check_latest_release().expect("live GitHub check should succeed");
        eprintln!("Live GitHub update check result: {res:?}");
    }
}
