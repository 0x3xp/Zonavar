mod engine;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use clap::Parser;
use engine::arguments::{Cli, Command, EnumArgs, OutputFormat, ScanArgs};
use engine::banner;
use engine::fingerprint::{Fingerprint, Status};
use engine::scan::ScanResult;
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};

fn label(status: &Status) -> &'static str {
    match status {
        Status::Potential => "POTENTIAL",
        Status::NeedsHttpCheck => "NEEDS-HTTP",
        Status::Likely => "LIKELY",
        Status::NotConfirmed => "not confirmed",
    }
}

async fn run_scan(
    targets: Vec<String>,
    fps: &[Fingerprint],
    client: &reqwest::Client,
    concurrency: usize,
    check_tls: bool,
    findings_only: bool,
    quiet: bool,
    tui_state: Option<engine::tui::SharedState>,
) -> Vec<ScanResult> {
    let total = targets.len();

    if let Some(ref st) = tui_state {
        let mut s = st.lock().unwrap();
        s.total_targets = total;
        s.phase = "Scanning".to_string();
    }

    let pb = if !quiet && tui_state.is_none() {
        let pb = ProgressBar::new(total as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template(
                    "  {spinner:.cyan} [{bar:40.cyan/dark_gray}] {pos}/{len} ({eta}) {msg}",
                )
                .unwrap()
                .progress_chars("━━╌"),
        );
        Some(pb)
    } else {
        None
    };

    let counter = Arc::new(AtomicUsize::new(0));
    let collected = Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(total)));

    stream::iter(targets)
        .map(|t| {
            let counter = counter.clone();
            let collected = collected.clone();
            let pb = pb.clone();
            let tui_state = tui_state.clone();
            async move {
                let result = engine::scan::scan_one(t, client, fps, check_tls).await;
                let count = counter.fetch_add(1, Ordering::Relaxed) + 1;

                if let Some(ref pb) = pb {
                    pb.set_position(count as u64);
                    if let Some(ref f) = result.finding {
                        pb.set_message(format!("[{}] {}", label(&f.status), result.subdomain));
                    }
                }

                if let Some(ref st) = tui_state {
                    let mut s = st.lock().unwrap();
                    s.scanned = count;
                    s.results.push(result.clone());
                }

                if !quiet && tui_state.is_none() && pb.is_none() {
                    let line = engine::output::format_result(&result);
                    if !findings_only || result.finding.is_some() {
                        eprintln!("{:<50} {line}", result.subdomain);
                    }
                }

                collected.lock().await.push(result);
            }
        })
        .buffer_unordered(concurrency.max(1))
        .collect::<Vec<()>>()
        .await;

    if let Some(ref pb) = pb {
        pb.finish_with_message("done");
    }

    Arc::try_unwrap(collected)
        .unwrap_or_else(|a| {
            let guard = a.blocking_lock();
            tokio::sync::Mutex::new(guard.clone())
        })
        .into_inner()
}

fn write_output(results: &[ScanResult], output: &Path, format: &OutputFormat) {
    let ext = output
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    let result = match (ext, format) {
        ("json", _) | (_, OutputFormat::Json) => engine::output::write_json(results, output),
        ("csv", _) | (_, OutputFormat::Csv) => engine::output::write_csv(results, output),
        _ => engine::output::write_txt(results, output),
    };

    match result {
        Ok(()) => eprintln!("  output written to {}", output.display()),
        Err(e) => eprintln!("  error writing output: {e}"),
    }
}

fn print_summary(results: &[ScanResult], quiet: bool) {
    if quiet {
        return;
    }

    let total = results.len();
    let findings = results.iter().filter(|r| r.finding.is_some()).count();
    let likely = results
        .iter()
        .filter(|r| matches!(&r.finding, Some(f) if f.status == Status::Likely))
        .count();
    let potential = results
        .iter()
        .filter(|r| matches!(&r.finding, Some(f) if f.status == Status::Potential))
        .count();
    let dangling = results
        .iter()
        .filter(|r| r.dns_summary.contains("dangling"))
        .count();
    let tls_issues = results
        .iter()
        .filter(|r| r.tls.cert_expired || r.tls.cert_mismatch || r.tls.cert_self_signed)
        .count();

    eprintln!();
    eprintln!("  \x1b[36m╔══════════════════════════════════════╗\x1b[0m");
    eprintln!("  \x1b[36m║\x1b[0m       \x1b[1;36mScan Summary\x1b[0m                 \x1b[36m║\x1b[0m");
    eprintln!("  \x1b[36m╠══════════════════════════════════════╣\x1b[0m");
    eprintln!("  \x1b[36m║\x1b[0m  Total scanned:  {total:<19} \x1b[36m║\x1b[0m");
    eprintln!("  \x1b[36m║\x1b[0m  Findings:       \x1b[{}m{findings:<19}\x1b[0m \x1b[36m║\x1b[0m",
        if findings > 0 { "1;31" } else { "32" });
    eprintln!("  \x1b[36m║\x1b[0m  LIKELY:         \x1b[1;31m{likely:<19}\x1b[0m \x1b[36m║\x1b[0m");
    eprintln!("  \x1b[36m║\x1b[0m  POTENTIAL:      \x1b[33m{potential:<19}\x1b[0m \x1b[36m║\x1b[0m");
    eprintln!("  \x1b[36m║\x1b[0m  Dangling CNAME: \x1b[33m{dangling:<19}\x1b[0m \x1b[36m║\x1b[0m");
    eprintln!("  \x1b[36m║\x1b[0m  TLS issues:     \x1b[{}m{tls_issues:<19}\x1b[0m \x1b[36m║\x1b[0m",
        if tls_issues > 0 { "1;31" } else { "32" });
    eprintln!("  \x1b[36m╚══════════════════════════════════════╝\x1b[0m");
    eprintln!();
}

fn print_findings_to_stdout(results: &[ScanResult], json: bool, findings_only: bool) {
    if json {
        let filtered: Vec<&ScanResult> = if findings_only {
            results.iter().filter(|r| r.finding.is_some()).collect()
        } else {
            results.iter().collect()
        };
        println!("{}", serde_json::to_string_pretty(&filtered).unwrap());
        return;
    }

    for r in results {
        if findings_only && r.finding.is_none() {
            continue;
        }
        let line = engine::output::format_result(r);
        println!("{:<50} {line}", r.subdomain);
    }
}

fn load_scope(path: &Path) -> Result<Vec<String>, String> {
    let content =
        std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(engine::input::clean(&content))
}

fn filter_in_scope(targets: Vec<String>, scope: &[String]) -> Vec<String> {
    if scope.is_empty() {
        return targets;
    }
    targets
        .into_iter()
        .filter(|t| scope.iter().any(|s| t == s || t.ends_with(&format!(".{s}"))))
        .collect()
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan(args) => cmd_scan(args).await,
        Command::Enum(args) => cmd_enum(args).await,
    }
}

fn run_tui_thread(state: engine::tui::SharedState) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        if let Err(e) = engine::tui::run_blocking(state) {
            eprintln!("TUI error: {e}");
        }
    })
}

async fn cmd_scan(args: ScanArgs) {
    if !args.quiet {
        banner::print();
    }

    init_tracing(args.verbose);

    let mut targets = match engine::input::targets(args.target.clone(), args.list.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    if let Some(ref scope_path) = args.scope {
        match load_scope(scope_path) {
            Ok(scope) => {
                let before = targets.len();
                targets = filter_in_scope(targets, &scope);
                if !args.quiet {
                    eprintln!("  scope filter: {before} -> {} targets", targets.len());
                }
            }
            Err(e) => {
                eprintln!("scope error: {e}");
                std::process::exit(2);
            }
        }
    }

    let fps = load_fingerprints();
    let client = build_client(args.timeout);

    if !args.quiet && !args.tui {
        eprintln!("  scanning {} target(s)\n", targets.len());
    }

    if args.tui {
        let state = engine::tui::new_shared_state();
        let tui_state = state.clone();
        let tui_handle = run_tui_thread(state);

        let results = run_scan(
            targets,
            &fps,
            &client,
            args.concurrency,
            args.tls,
            false,
            true,
            Some(tui_state.clone()),
        )
        .await;

        tui_state.lock().unwrap().finished = true;
        let _ = tui_handle.join();

        if let Some(ref output) = args.output {
            write_output(&results, output, &args.format);
        }
    } else {
        let results = run_scan(
            targets,
            &fps,
            &client,
            args.concurrency,
            args.tls,
            args.findings_only,
            args.quiet,
            None,
        )
        .await;

        print_findings_to_stdout(&results, args.json, args.findings_only);
        print_summary(&results, args.quiet);

        if let Some(ref output) = args.output {
            write_output(&results, output, &args.format);
        }
    }
}

async fn cmd_enum(args: EnumArgs) {
    if !args.quiet {
        banner::print();
    }

    init_tracing(args.verbose);

    let domains = match engine::input::targets(args.domain.clone(), args.list.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let fps = load_fingerprints();
    let enum_client = match engine::http::enum_client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("http client error: {e}");
            std::process::exit(2);
        }
    };
    let scan_client = build_client(args.timeout);

    let tui_state = if args.tui {
        Some(engine::tui::new_shared_state())
    } else {
        None
    };

    let tui_handle = tui_state.as_ref().map(|st| run_tui_thread(st.clone()));

    if !args.quiet && tui_state.is_none() {
        eprintln!(
            "  enumerating subdomains for {} domain(s) using 5 passive sources...\n",
            domains.len()
        );
    }

    // Phase 1: enumerate subdomains
    let enum_pb = if !args.quiet && tui_state.is_none() {
        let pb = ProgressBar::new(domains.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template(
                    "  {spinner:.magenta} Enumerating [{bar:40.magenta/dark_gray}] {pos}/{len} {msg}",
                )
                .unwrap()
                .progress_chars("━━╌"),
        );
        Some(pb)
    } else {
        None
    };

    let mut all_subdomains = Vec::new();

    for (i, domain) in domains.iter().enumerate() {
        if let Some(ref pb) = enum_pb {
            pb.set_message(domain.clone());
        }

        if let Some(ref st) = tui_state {
            let mut s = st.lock().unwrap();
            s.phase = "Enumerating".to_string();
            s.domains_enumerated = i;
        }

        let result = engine::subdomain::enumerate(&enum_client, domain).await;

        if let Some(ref pb) = enum_pb {
            pb.set_position((i + 1) as u64);
        }

        if let Some(ref st) = tui_state {
            let mut s = st.lock().unwrap();
            s.subdomains_found += result.subdomains.len();
            s.domains_enumerated = i + 1;
            for src in &result.sources {
                s.enum_sources.push((src.name.to_string(), src.count));
            }
        }

        if !args.quiet && tui_state.is_none() {
            let source_info: Vec<String> = result
                .sources
                .iter()
                .map(|s| {
                    if s.count > 0 {
                        format!("\x1b[32m{}:{}\x1b[0m", s.name, s.count)
                    } else {
                        format!("\x1b[90m{}:0\x1b[0m", s.name)
                    }
                })
                .collect();
            let error_info: Vec<String> = result
                .errors
                .iter()
                .map(|e| format!("\x1b[31m{e}\x1b[0m"))
                .collect();

            if let Some(ref pb) = enum_pb {
                let mut line = format!(
                    "    {domain}: \x1b[1;36m{}\x1b[0m unique [{}]",
                    result.subdomains.len(),
                    source_info.join(", ")
                );
                if !error_info.is_empty() {
                    line.push_str(&format!(" \x1b[31m[failed: {}]\x1b[0m", error_info.join(", ")));
                }
                pb.println(line);
            }
        }

        all_subdomains.extend(result.subdomains);
    }

    // deduplicate across domains
    all_subdomains.sort();
    all_subdomains.dedup();

    if let Some(ref pb) = enum_pb {
        pb.finish_with_message(format!("found {} unique subdomains", all_subdomains.len()));
    }

    if all_subdomains.is_empty() {
        eprintln!("  no subdomains found");
        if let Some(handle) = tui_handle {
            if let Some(ref st) = tui_state {
                st.lock().unwrap().finished = true;
            }
            let _ = handle.join();
        }
        std::process::exit(0);
    }

    if !args.quiet && tui_state.is_none() {
        eprintln!(
            "\n  scanning {} subdomain(s)...\n",
            all_subdomains.len()
        );
    }

    // Phase 2: scan all subdomains
    let results = run_scan(
        all_subdomains,
        &fps,
        &scan_client,
        args.concurrency,
        args.tls,
        args.findings_only,
        args.quiet || tui_state.is_some(),
        tui_state.clone(),
    )
    .await;

    if let Some(ref st) = tui_state {
        st.lock().unwrap().finished = true;
    }

    if let Some(handle) = tui_handle {
        let _ = handle.join();
    }

    if tui_state.is_none() {
        print_findings_to_stdout(&results, false, args.findings_only);
        print_summary(&results, args.quiet);
    }

    if let Some(ref output) = args.output {
        write_output(&results, output, &args.format);
    }
}

fn init_tracing(verbose: u8) {
    if verbose > 0 {
        let filter = match verbose {
            1 => "zonavar=info",
            2 => "zonavar=debug",
            _ => "zonavar=trace",
        };
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    }
}

fn load_fingerprints() -> Vec<Fingerprint> {
    match engine::fingerprint::load() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("fingerprint error: {e}");
            std::process::exit(2);
        }
    }
}

fn build_client(timeout: u64) -> reqwest::Client {
    match engine::http::client_with_timeout(timeout) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("http client error: {e}");
            std::process::exit(2);
        }
    }
}
