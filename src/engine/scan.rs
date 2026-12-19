use serde::Serialize;

use super::dns::{self, DnsOutcome};
use super::fingerprint::{self, Finding, Fingerprint, Status};
use super::http;
use super::tls::{self, TlsInfo};

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub subdomain: String,
    pub dns_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<Finding>,
    pub tls: TlsInfo,
    pub cname_chain: Vec<String>,
}

pub fn describe_dns(out: &DnsOutcome) -> String {
    match out {
        DnsOutcome::Failed(e) => format!("[error] {e}"),
        DnsOutcome::NxDomain { chain } if chain.is_empty() => {
            "NXDOMAIN (no CNAME)".to_string()
        }
        DnsOutcome::NxDomain { chain } => {
            format!("NXDOMAIN after {}", chain.join(" -> "))
        }
        DnsOutcome::Resolved {
            chain,
            has_address: false,
        } if !chain.is_empty() => {
            format!(
                "dangling CNAME: chain ends at {} with no address",
                chain.last().unwrap()
            )
        }
        DnsOutcome::Resolved { chain, .. } if chain.is_empty() => "resolved (no CNAME)".to_string(),
        DnsOutcome::Resolved { chain, .. } => {
            format!("resolved (CNAME {})", chain.join(" -> "))
        }
    }
}

fn extract_chain(out: &DnsOutcome) -> Vec<String> {
    match out {
        DnsOutcome::NxDomain { chain } | DnsOutcome::Resolved { chain, .. } => chain.clone(),
        DnsOutcome::Failed(_) => Vec::new(),
    }
}

pub async fn scan_one(
    target: String,
    client: &reqwest::Client,
    fps: &[Fingerprint],
    check_tls: bool,
) -> ScanResult {
    let out = dns::resolve(&target).await;
    let dns_summary = describe_dns(&out);
    let cname_chain = extract_chain(&out);

    let finding = match fingerprint::evaluate(&out, fps) {
        Some(f) if f.status == Status::NeedsHttpCheck => {
            match http::fetch_body(client, &target).await {
                Ok(body) => Some(fingerprint::confirm_http(f, &body, fps)),
                Err(e) => {
                    let mut f = f;
                    f.reason = format!("HTTP check failed: {e}");
                    Some(f)
                }
            }
        }
        other => other,
    };

    let tls = if check_tls {
        tls::check(&target).await
    } else {
        TlsInfo::no_tls()
    };

    ScanResult {
        subdomain: target,
        dns_summary,
        finding,
        tls,
        cname_chain,
    }
}
