use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "zonavar",
    version,
    about = "Advanced subdomain takeover detection and validation framework",
    long_about = "\n\x1b[1;36mZ O N A V A R\x1b[0m \x1b[31m◉━━◉━━◉╌╌ ✖\x1b[0m\n\nAdvanced subdomain takeover detection and validation framework written in Rust.\n\nFeatures:\n  \x1b[36m•\x1b[0m Subdomain enumeration via 5 passive sources (crt.sh, HackerTarget, AlienVault, URLScan, RapidDNS)\n  \x1b[36m•\x1b[0m DNS CNAME chain resolution and dangling record detection\n  \x1b[36m•\x1b[0m 40+ cloud service fingerprinting (AWS, Azure, GCP, Netlify, Vercel, etc.)\n  \x1b[36m•\x1b[0m HTTP response body validation for takeover confirmation\n  \x1b[36m•\x1b[0m TLS certificate analysis (expired, mismatched, self-signed)\n  \x1b[36m•\x1b[0m Interactive TUI dashboard with real-time results\n  \x1b[36m•\x1b[0m JSON, CSV, and plain text output formats\n\nExamples:\n  \x1b[33mzonavar scan\x1b[0m sub.example.com                     Scan a single subdomain\n  \x1b[33mzonavar scan\x1b[0m -l targets.txt --tls                 Scan from file with TLS check\n  \x1b[33mzonavar scan\x1b[0m -l targets.txt --json -o results.json JSON output to file\n  \x1b[33mzonavar scan\x1b[0m -l targets.txt --tui --tls            Interactive TUI dashboard\n  \x1b[33mzonavar enum\x1b[0m example.com --tls --tui               Enumerate + scan with TUI\n  \x1b[33mzonavar enum\x1b[0m -l domains.txt -o report.csv          Enumerate + scan, CSV output\n  cat subs.txt | \x1b[33mzonavar scan\x1b[0m --findings-only        Pipe input, findings only",
    after_help = "\x1b[1;36mzonavar\x1b[0m \x1b[90mv1.0.0 | https://github.com/0x3xp/zonavar\x1b[0m"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan domains/subdomains for takeover vulnerabilities
    #[command(
        long_about = "Scan known domains or subdomains for subdomain takeover vulnerabilities.\n\nResolves DNS CNAME chains, fingerprints cloud services, validates via HTTP\nresponse body matching, and optionally analyzes TLS certificates.",
        after_help = "\x1b[90mExamples:\n  zonavar scan sub.example.com\n  zonavar scan -l targets.txt --tls --tui\n  zonavar scan -l targets.txt --json --findings-only -o results.json\n  zonavar scan -l targets.txt -c 100 --scope scope.txt -q\x1b[0m"
    )]
    Scan(ScanArgs),

    /// Enumerate subdomains for domains, then scan all of them
    #[command(
        long_about = "Enumerate subdomains using 5 passive sources (crt.sh, HackerTarget, AlienVault OTX,\nURLScan.io, RapidDNS) in parallel, then scan all discovered subdomains for\ntakeover vulnerabilities.",
        after_help = "\x1b[90mExamples:\n  zonavar enum example.com --tls\n  zonavar enum -l domains.txt --tui --tls -o report.json\n  zonavar enum example.com -q --json > results.json\x1b[0m"
    )]
    Enum(EnumArgs),
}

#[derive(Args)]
#[command(args_conflicts_with_subcommands = false)]
pub struct ScanArgs {
    /// Single target domain or subdomain to scan
    #[arg(value_name = "TARGET")]
    pub target: Option<String>,

    /// File containing a list of domains/subdomains (one per line)
    #[arg(short = 'l', long = "list", value_name = "FILE", conflicts_with = "target")]
    pub list: Option<PathBuf>,

    /// Scope file: only scan subdomains matching these root domains
    #[arg(long, value_name = "FILE")]
    pub scope: Option<PathBuf>,

    /// Output results as JSON to stdout
    #[arg(short = 'j', long = "json")]
    pub json: bool,

    /// Write results to a file (format auto-detected from extension: .json, .csv, .txt)
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Number of concurrent scan tasks
    #[arg(short = 'c', long = "concurrency", value_name = "NUM", default_value_t = 50)]
    pub concurrency: usize,

    /// Enable TLS certificate analysis (expiry, mismatch, self-signed)
    #[arg(short = 't', long = "tls")]
    pub tls: bool,

    /// Only show findings (suppress clean/negative results)
    #[arg(short = 'f', long = "findings-only")]
    pub findings_only: bool,

    /// Launch interactive TUI dashboard with real-time results
    #[arg(long = "tui")]
    pub tui: bool,

    /// Timeout in seconds for each DNS/HTTP/TLS probe
    #[arg(long, value_name = "SECS", default_value_t = 10)]
    pub timeout: u64,

    /// Increase verbosity (-v info, -vv debug, -vvv trace)
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Suppress banner, progress bar, and summary output
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Output format when -o file has no recognizable extension [default: txt]
    #[arg(long, value_enum, default_value_t = OutputFormat::Txt)]
    pub format: OutputFormat,
}

#[derive(Args)]
pub struct EnumArgs {
    /// Single root domain to enumerate subdomains for
    #[arg(value_name = "DOMAIN")]
    pub domain: Option<String>,

    /// File containing root domains to enumerate (one per line)
    #[arg(short = 'l', long = "list", value_name = "FILE", conflicts_with = "domain")]
    pub list: Option<PathBuf>,

    /// Write results to a file (format auto-detected from extension: .json, .csv, .txt)
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Number of concurrent scan tasks
    #[arg(short = 'c', long = "concurrency", value_name = "NUM", default_value_t = 50)]
    pub concurrency: usize,

    /// Enable TLS certificate analysis (expiry, mismatch, self-signed)
    #[arg(short = 't', long = "tls")]
    pub tls: bool,

    /// Only show findings (suppress clean/negative results)
    #[arg(short = 'f', long = "findings-only")]
    pub findings_only: bool,

    /// Launch interactive TUI dashboard with real-time results
    #[arg(long = "tui")]
    pub tui: bool,

    /// Timeout in seconds for each DNS/HTTP/TLS probe
    #[arg(long, value_name = "SECS", default_value_t = 10)]
    pub timeout: u64,

    /// Increase verbosity (-v info, -vv debug, -vvv trace)
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Suppress banner, progress bar, and summary output
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Output format when -o file has no recognizable extension [default: txt]
    #[arg(long, value_enum, default_value_t = OutputFormat::Txt)]
    pub format: OutputFormat,
}

#[derive(Clone, ValueEnum, Debug)]
pub enum OutputFormat {
    /// Plain text output
    Txt,
    /// JSON structured output
    Json,
    /// CSV spreadsheet output
    Csv,
}
