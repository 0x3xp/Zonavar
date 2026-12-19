use serde::Deserialize;

use super::dns::DnsOutcome;

#[derive(Debug, Clone, Deserialize)]
pub struct Fingerprint {
    pub name: String,
    pub cname_suffixes: Vec<String>,
    #[serde(default)]
    pub nxdomain_vulnerable: bool,
    pub http_body_match: Option<String>,
}

#[derive(Deserialize)]
struct FingerprintFile {
    service: Vec<Fingerprint>,
}

/// Fingerprints are compiled into the binary.
pub fn load() -> Result<Vec<Fingerprint>, toml::de::Error> {
    let file: FingerprintFile = toml::from_str(include_str!("../../fingerprints/services.toml"))?;
    Ok(file.service)
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum Status {
    /// Dangling CNAME to a service where NXDOMAIN alone indicates takeover risk
    Potential,
    /// Service recognised; an HTTP check is needed before saying anything more
    NeedsHttpCheck,
    /// HTTP body contained the service's unclaimed-resource marker
    Likely,
    /// HTTP body did not contain the marker
    NotConfirmed,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub service: String,
    pub target: String,
    pub status: Status,
    pub reason: String,
}

fn host_matches(host: &str, suffix: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.to_ascii_lowercase();
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

fn find<'a>(host: &str, fps: &'a [Fingerprint]) -> Option<&'a Fingerprint> {
    fps.iter()
        .find(|fp| fp.cname_suffixes.iter().any(|s| host_matches(host, s)))
}

/// Decide what a DNS result means. DNS-only for now.
pub fn evaluate(outcome: &DnsOutcome, fps: &[Fingerprint]) -> Option<Finding> {
    match outcome {
        DnsOutcome::NxDomain { chain } => {
            let target = chain.last()?; // NXDOMAIN with no CNAME is not a takeover signal
            let fp = find(target, fps)?;
            fp.nxdomain_vulnerable.then(|| Finding {
                service: fp.name.clone(),
                target: target.clone(),
                status: Status::Potential,
                reason: format!("CNAME target {target} does not exist (NXDOMAIN)"),
            })
        }
        DnsOutcome::Resolved { chain, .. } => {
            let target = chain.last()?;
            let fp = find(target, fps)?;
            fp.http_body_match.as_ref().map(|_| Finding {
                service: fp.name.clone(),
                target: target.clone(),
                status: Status::NeedsHttpCheck,
                reason: "service recognised; check the HTTP response for its unclaimed-resource page".into(),
            })
        }
        DnsOutcome::Failed(_) => None,
    }
}

/// Upgrade or downgrade a finding using the HTTP response body.
pub fn confirm_http(mut finding: Finding, body: &str, fps: &[Fingerprint]) -> Finding {
    let marker = fps
        .iter()
        .find(|f| f.name == finding.service)
        .and_then(|f| f.http_body_match.as_deref());
    match marker {
        Some(m) if body.contains(m) => {
            finding.status = Status::Likely;
            finding.reason = format!(
                "HTTP response contains the {} unclaimed-resource marker",
                finding.service
            );
        }
        _ => {
            finding.status = Status::NotConfirmed;
            finding.reason = "HTTP response did not contain the unclaimed-resource marker".into();
        }
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nx(chain: &[&str]) -> DnsOutcome {
        DnsOutcome::NxDomain { chain: chain.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn loads_file() {
        assert!(!load().unwrap().is_empty());
    }

    #[test]
    fn nxdomain_on_azure_is_potential() {
        let fps = load().unwrap();
        let f = evaluate(&nx(&["old-app.azurewebsites.net"]), &fps).unwrap();
        assert_eq!(f.status, Status::Potential);
    }

    #[test]
    fn nxdomain_without_cname_is_nothing() {
        assert!(evaluate(&nx(&[]), &load().unwrap()).is_none());
    }

    #[test]
    fn lookalike_domain_does_not_match() {
        let fps = load().unwrap();
        assert!(evaluate(&nx(&["evilazurewebsites.net"]), &fps).is_none());
    }

    #[test]
    fn github_pages_needs_http() {
        let fps = load().unwrap();
        let out = DnsOutcome::Resolved { chain: vec!["user.github.io".into()], has_address: true };
        assert_eq!(evaluate(&out, &fps).unwrap().status, Status::NeedsHttpCheck);
    }
}
