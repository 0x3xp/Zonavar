use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct EnumSource {
    pub name: &'static str,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct EnumResult {
    pub subdomains: Vec<String>,
    pub sources: Vec<EnumSource>,
    #[allow(dead_code)]
    pub errors: Vec<String>,
}

pub async fn enumerate(client: &reqwest::Client, domain: &str) -> EnumResult {
    let seen = Arc::new(Mutex::new(HashSet::<String>::new()));
    let all_subs = Arc::new(Mutex::new(Vec::<String>::new()));
    let sources = Arc::new(Mutex::new(Vec::<EnumSource>::new()));
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));

    macro_rules! spawn_source {
        ($name:expr, $fetch:ident) => {{
            let c = client.clone();
            let d = domain.to_string();
            let seen = seen.clone();
            let all = all_subs.clone();
            let src = sources.clone();
            let err = errors.clone();
            tokio::spawn(async move {
                let result = retry_fetch($name, || $fetch(&c, &d)).await;
                collect_source($name, result, &seen, &all, &src, &err).await;
            })
        }};
    }

    let tasks = vec![
        spawn_source!("crt.sh", crtsh_fetch),
        spawn_source!("HackerTarget", hackertarget_fetch),
        spawn_source!("AlienVault OTX", alienvault_fetch),
        spawn_source!("URLScan.io", urlscan_fetch),
        spawn_source!("RapidDNS", rapiddns_fetch),
    ];

    for t in tasks {
        let _ = t.await;
    }

    let mut subs = Arc::try_unwrap(all_subs)
        .unwrap_or_else(|a| {
            let guard = a.blocking_lock();
            guard.clone().into()
        })
        .into_inner();
    subs.sort();
    subs.dedup();

    EnumResult {
        subdomains: subs,
        sources: Arc::try_unwrap(sources)
            .unwrap_or_else(|a| a.blocking_lock().clone().into())
            .into_inner(),
        errors: Arc::try_unwrap(errors)
            .unwrap_or_else(|a| a.blocking_lock().clone().into())
            .into_inner(),
    }
}

async fn retry_fetch<F, Fut>(name: &str, f: F) -> Result<Vec<String>, String>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<String>, String>>,
{
    let delays = [0, 2, 5];
    let mut last_err = String::new();

    for (attempt, delay) in delays.iter().enumerate() {
        if *delay > 0 {
            tracing::debug!("{name}: retry #{attempt} after {delay}s");
            tokio::time::sleep(Duration::from_secs(*delay)).await;
        }

        match f().await {
            Ok(results) => return Ok(results),
            Err(e) => {
                tracing::debug!("{name}: attempt {attempt} failed: {e}");
                last_err = e;
            }
        }
    }

    Err(last_err)
}

async fn collect_source(
    name: &'static str,
    result: Result<Vec<String>, String>,
    seen: &Arc<Mutex<HashSet<String>>>,
    all: &Arc<Mutex<Vec<String>>>,
    sources: &Arc<Mutex<Vec<EnumSource>>>,
    errors: &Arc<Mutex<Vec<String>>>,
) {
    match result {
        Ok(found) => {
            let mut new_count = 0usize;
            let mut seen_guard = seen.lock().await;
            let mut all_guard = all.lock().await;
            for sub in &found {
                if seen_guard.insert(sub.clone()) {
                    all_guard.push(sub.clone());
                    new_count += 1;
                }
            }
            drop(seen_guard);
            drop(all_guard);
            sources.lock().await.push(EnumSource {
                name,
                count: new_count,
            });
            tracing::debug!("{name}: found {} subdomains ({new_count} new)", found.len());
        }
        Err(e) => {
            tracing::debug!("{name} failed: {e}");
            errors.lock().await.push(format!("{name}: {e}"));
            sources.lock().await.push(EnumSource { name, count: 0 });
        }
    }
}

fn clean_subdomain(raw: &str, domain: &str) -> Option<String> {
    let name = raw.trim().to_ascii_lowercase();
    let name = name.strip_prefix("*.").unwrap_or(&name);
    let name = name.trim_end_matches('.');
    if name.is_empty() || !name.contains('.') {
        return None;
    }
    if name != domain && !name.ends_with(&format!(".{domain}")) {
        return None;
    }
    if name.contains(' ') || name.contains('*') || name.contains('/') {
        return None;
    }
    Some(name.to_string())
}

// ── crt.sh (Certificate Transparency) ─────────────────────────────────────────

#[derive(Deserialize)]
struct CrtShEntry {
    name_value: String,
}

async fn crtsh_fetch(client: &reqwest::Client, domain: &str) -> Result<Vec<String>, String> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(45))
        .send()
        .await
        .map_err(|e| format!("request: {e}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::SERVICE_UNAVAILABLE
    {
        return Err(format!("rate limited (HTTP {status})"));
    }
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }

    let body = resp.text().await.map_err(|e| format!("body: {e}"))?;
    if body.trim().is_empty() || body.trim() == "[]" {
        return Ok(Vec::new());
    }

    let entries: Vec<CrtShEntry> =
        serde_json::from_str(&body).map_err(|e| format!("parse: {e}"))?;

    let mut results = Vec::new();
    for entry in entries {
        for name in entry.name_value.split('\n') {
            if let Some(sub) = clean_subdomain(name, domain) {
                results.push(sub);
            }
        }
    }
    Ok(results)
}

// ── HackerTarget ───────────────────────────────────────────────────────────────

async fn hackertarget_fetch(
    client: &reqwest::Client,
    domain: &str,
) -> Result<Vec<String>, String> {
    let url = format!("https://api.hackertarget.com/hostsearch/?q={domain}");
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("request: {e}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err("rate limited".into());
    }
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }

    let body = resp.text().await.map_err(|e| format!("body: {e}"))?;
    if body.contains("API count exceeded") {
        return Err("API rate limit exceeded".into());
    }
    if body.starts_with("error") || body.trim() == "No records found" {
        return Ok(Vec::new());
    }

    let mut results = Vec::new();
    for line in body.lines() {
        if let Some(host) = line.split(',').next() {
            if let Some(sub) = clean_subdomain(host, domain) {
                results.push(sub);
            }
        }
    }
    Ok(results)
}

// ── AlienVault OTX ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct OtxResponse {
    passive_dns: Vec<OtxEntry>,
}

#[derive(Deserialize)]
struct OtxEntry {
    hostname: String,
}

async fn alienvault_fetch(
    client: &reqwest::Client,
    domain: &str,
) -> Result<Vec<String>, String> {
    let url = format!(
        "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns?limit=500"
    );
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("request: {e}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::FORBIDDEN
    {
        return Err(format!("rate limited (HTTP {status})"));
    }
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }

    let body = resp.text().await.map_err(|e| format!("body: {e}"))?;
    let parsed: OtxResponse =
        serde_json::from_str(&body).map_err(|e| format!("parse: {e}"))?;

    let mut results = Vec::new();
    for entry in parsed.passive_dns {
        if let Some(sub) = clean_subdomain(&entry.hostname, domain) {
            results.push(sub);
        }
    }
    Ok(results)
}

// ── URLScan.io ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct UrlscanResponse {
    results: Vec<UrlscanResult>,
}

#[derive(Deserialize)]
struct UrlscanResult {
    page: UrlscanPage,
}

#[derive(Deserialize)]
struct UrlscanPage {
    domain: String,
}

async fn urlscan_fetch(
    client: &reqwest::Client,
    domain: &str,
) -> Result<Vec<String>, String> {
    let url = format!("https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000");
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("request: {e}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::FORBIDDEN
    {
        return Err(format!("rate limited (HTTP {status})"));
    }
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }

    let body = resp.text().await.map_err(|e| format!("body: {e}"))?;
    let parsed: UrlscanResponse =
        serde_json::from_str(&body).map_err(|e| format!("parse: {e}"))?;

    let mut results = Vec::new();
    for entry in parsed.results {
        if let Some(sub) = clean_subdomain(&entry.page.domain, domain) {
            results.push(sub);
        }
    }
    Ok(results)
}

// ── RapidDNS ───────────────────────────────────────────────────────────────────

async fn rapiddns_fetch(
    client: &reqwest::Client,
    domain: &str,
) -> Result<Vec<String>, String> {
    let url = format!("https://rapiddns.io/subdomain/{domain}?full=1");
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("request: {e}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status == reqwest::StatusCode::FORBIDDEN
    {
        return Err(format!("rate limited (HTTP {status})"));
    }
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }

    let body = resp.text().await.map_err(|e| format!("body: {e}"))?;

    let mut results = Vec::new();
    for segment in body.split("<td>") {
        if let Some(end) = segment.find("</td>") {
            let cell = segment[..end].trim();
            let text = if let Some(start) = cell.find('>') {
                if let Some(aend) = cell[start + 1..].find('<') {
                    &cell[start + 1..start + 1 + aend]
                } else {
                    cell
                }
            } else {
                cell
            };
            if let Some(sub) = clean_subdomain(text, domain) {
                results.push(sub);
            }
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_valid() {
        assert_eq!(
            clean_subdomain("sub.example.com", "example.com"),
            Some("sub.example.com".into())
        );
    }

    #[test]
    fn clean_wildcard() {
        assert_eq!(
            clean_subdomain("*.example.com", "example.com"),
            Some("example.com".into())
        );
    }

    #[test]
    fn clean_wrong_domain() {
        assert_eq!(clean_subdomain("sub.other.com", "example.com"), None);
    }

    #[test]
    fn clean_invalid() {
        assert_eq!(clean_subdomain("", "example.com"), None);
        assert_eq!(clean_subdomain("no dots", "example.com"), None);
    }
}
