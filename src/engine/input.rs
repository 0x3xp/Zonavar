use std::collections::HashSet;
use std::io::{IsTerminal, Read};
use std::path::Path;

/// Collect targets from the positional argument, a list file, or piped stdin.
pub fn targets(target: Option<String>, list: Option<&Path>) -> Result<Vec<String>, String> {
    let raw = if let Some(t) = target {
        t
    } else if let Some(path) = list {
        std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?
    } else if !std::io::stdin().is_terminal() {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("stdin: {e}"))?;
        buf
    } else {
        return Err("no targets: pass a domain, use -l FILE, or pipe input".into());
    };

    let list = clean(&raw);
    if list.is_empty() {
        return Err("no valid targets found in the input".into());
    }
    Ok(list)
}

/// Normalise one line: drop comments, schemes, paths and ports; lowercase.
fn normalise(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let line = line
        .strip_prefix("https://")
        .or_else(|| line.strip_prefix("http://"))
        .unwrap_or(line);
    let host = line.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?; // drop user@
    let host = host.split(':').next()?; // drop :port
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.starts_with('*') {
        return None;
    }
    Some(host)
}

/// Normalise every line and remove duplicates, keeping the original order.
pub fn clean(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    raw.lines()
        .filter_map(normalise)
        .filter(|h| seen.insert(h.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_and_dedupes() {
        let raw = "A.example.com\n# comment\n\nhttps://b.example.com/path?x=1\nA.EXAMPLE.com.\n*.wild.example.com\nc.example.com:8443\n";
        assert_eq!(clean(raw), vec!["a.example.com", "b.example.com", "c.example.com"]);
    }
}
