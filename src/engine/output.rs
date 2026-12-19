use std::io::Write;
use std::path::Path;

use super::scan::ScanResult;

pub fn write_json(results: &[ScanResult], path: &Path) -> Result<(), String> {
    let json = serde_json::to_string_pretty(results)
        .map_err(|e| format!("JSON serialization: {e}"))?;

    let mut file = std::fs::File::create(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;

    file.write_all(json.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;

    Ok(())
}

pub fn write_csv(results: &[ScanResult], path: &Path) -> Result<(), String> {
    let mut file = std::fs::File::create(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;

    writeln!(
        file,
        "subdomain,status,service,cname_target,reason,has_tls,cert_subject,cert_expired,cert_mismatch,cert_self_signed"
    )
    .map_err(|e| format!("write header: {e}"))?;

    for r in results {
        let status = match &r.finding {
            Some(f) => crate::label(&f.status).to_string(),
            None => r.dns_summary.clone(),
        };
        let service = r.finding.as_ref().map(|f| f.service.as_str()).unwrap_or("");
        let target = r.finding.as_ref().map(|f| f.target.as_str()).unwrap_or("");
        let reason = r.finding.as_ref().map(|f| f.reason.as_str()).unwrap_or("");
        let tls = &r.tls;

        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&r.subdomain),
            csv_escape(status.as_str()),
            csv_escape(service),
            csv_escape(target),
            csv_escape(reason),
            tls.has_tls,
            csv_escape(tls.cert_subject.as_deref().unwrap_or("")),
            tls.cert_expired,
            tls.cert_mismatch,
            tls.cert_self_signed,
        )
        .map_err(|e| format!("write row: {e}"))?;
    }

    Ok(())
}

pub fn write_txt(results: &[ScanResult], path: &Path) -> Result<(), String> {
    let mut file = std::fs::File::create(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;

    for r in results {
        let line = format_result(r);
        writeln!(file, "{:<50} {line}", r.subdomain)
            .map_err(|e| format!("write: {e}"))?;
    }

    Ok(())
}

pub fn format_result(r: &ScanResult) -> String {
    let mut parts = Vec::new();

    if let Some(ref f) = r.finding {
        parts.push(format!(
            "[{}] {} via {} ({})",
            crate::label(&f.status),
            f.service,
            f.target,
            f.reason,
        ));
    } else {
        parts.push(r.dns_summary.clone());
    }

    if r.tls.has_tls {
        let mut tls_flags = Vec::new();
        if r.tls.cert_expired {
            tls_flags.push("EXPIRED");
        }
        if r.tls.cert_mismatch {
            tls_flags.push("MISMATCH");
        }
        if r.tls.cert_self_signed {
            tls_flags.push("SELF-SIGNED");
        }
        if !tls_flags.is_empty() {
            parts.push(format!("[TLS: {}]", tls_flags.join(", ")));
        }
    } else if let Some(ref e) = r.tls.error {
        if !e.contains("TCP connect") {
            parts.push(format!("[TLS error: {e}]"));
        }
    }

    parts.join(" ")
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
