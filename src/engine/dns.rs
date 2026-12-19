use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;

#[derive(Debug)]
pub enum DnsOutcome {
    /// Name resolves; `chain` holds each CNAME hop in order
    Resolved { chain: Vec<String>, has_address: bool },
    /// Name doesn't exist (NXDOMAIN)
    NxDomain { chain: Vec<String> },
    /// Timeout, SERVFAIL, etc. Not proof of anything
    Failed(String),
}

const MAX_HOPS: usize = 10;

pub async fn resolve(name: &str) -> DnsOutcome {
    let resolver = match TokioResolver::builder_tokio() {
        Ok(builder) => builder.build(),
        Err(e) => return DnsOutcome::Failed(format!("resolver setup: {e}")),
    };

    let mut chain: Vec<String> = Vec::new();
    let mut current = name.trim_end_matches('.').to_string();

    // Follow the CNAME chain hop by hop
    for _ in 0..MAX_HOPS {
        match resolver.lookup(format!("{current}."), RecordType::CNAME).await {
            Ok(answer) => {
                let targets: Vec<String> = answer
                    .iter()
                    .filter_map(|rdata| match rdata {
                        RData::CNAME(c) => Some(c.0.to_utf8().trim_end_matches('.').to_string()),
                        _ => None,
                    })
                    .collect();

                let Some(last) = targets.last().cloned() else { break };
                if chain.contains(&last) {
                    return DnsOutcome::Failed("CNAME loop detected".into());
                }
                chain.extend(targets);
                current = last;
            }
            Err(e) if e.is_nx_domain() => return DnsOutcome::NxDomain { chain },
            Err(e) if e.is_no_records_found() => break, // no further CNAME
            Err(e) => return DnsOutcome::Failed(e.to_string()),
        }
    }

    // End of chain: does the final name have an address?
    match resolver.lookup_ip(format!("{current}.")).await {
        Ok(ips) => DnsOutcome::Resolved {
            chain,
            has_address: ips.iter().next().is_some(),
        },
        Err(e) if e.is_nx_domain() => DnsOutcome::NxDomain { chain },
        Err(e) if e.is_no_records_found() => DnsOutcome::Resolved { chain, has_address: false },
        Err(e) => DnsOutcome::Failed(e.to_string()),
    }
}
