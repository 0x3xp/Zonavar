<p align="center">
  <img src="assets/banner.png" alt="Zonavar Banner" width="800"/>
</p>

<p align="center">
  <b>Advanced Subdomain Takeover Detection & Validation Framework</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-Rust-orange?style=flat-square" alt="Rust"/>
  <img src="https://img.shields.io/badge/version-1.0.0-cyan?style=flat-square" alt="Version"/>
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License"/>
</p>

---

Zonavar is a high-performance subdomain takeover detection framework written in Rust. It enumerates subdomains via Certificate Transparency logs, resolves DNS CNAME chains, fingerprints 40+ cloud services, validates takeover conditions via HTTP probing, and analyzes TLS certificates for misconfigurations — all with concurrent scanning and an interactive TUI dashboard.

## Features

- **Subdomain Enumeration** — Discovers subdomains via crt.sh Certificate Transparency logs
- **DNS Dangling Detection** — Follows CNAME chains to detect orphaned records (NXDOMAIN, missing A records)
- **Service Fingerprinting** — Identifies 40+ cloud/hosting services (AWS, Azure, GCP, Netlify, Vercel, Heroku, etc.)
- **HTTP Validation** — Confirms takeover potential by matching unclaimed-resource page signatures
- **TLS Certificate Analysis** — Detects expired, mismatched, and self-signed certificates
- **Interactive TUI** — Real-time dashboard with filterable results, TLS view, and statistics
- **Multiple Output Formats** — JSON, CSV, and plain text
- **High Concurrency** — Configurable parallelism with async I/O
- **Scope Filtering** — Restrict scanning to specific root domains

## Quick Start

```bash
# Install
cargo install --path .

# Scan a single subdomain
zonavar scan sub.example.com

# Scan from a file
zonavar scan -l targets.txt

# Enumerate subdomains for domains, then scan all of them
zonavar enum -l domains.txt --tls --tui

# Output as JSON
zonavar scan -l targets.txt --json -o results.json

# Full scan with TLS + TUI + output
zonavar enum example.com --tls --tui -o report.json
```

## Usage

See the full **[WIKI](WIKI.md)** for detailed documentation, all flags, examples, and architecture.

| Command | Description |
|---------|-------------|
| `zonavar scan` | Scan known subdomains for takeover vulnerabilities |
| `zonavar enum` | Enumerate subdomains first, then scan all of them |

### Key Flags

| Flag | Description |
|------|-------------|
| `-l, --list <FILE>` | Input file with domains/subdomains |
| `-o, --output <FILE>` | Write results to file (.json, .csv, .txt) |
| `--tls` | Enable TLS certificate analysis |
| `--tui` | Launch interactive TUI dashboard |
| `--json` | Output JSON to stdout |
| `--findings-only` | Show only vulnerable results |
| `-c, --concurrency <N>` | Parallel scans (default: 50) |
| `--scope <FILE>` | Restrict to in-scope root domains |
| `-v` | Increase verbosity (-vv, -vvv) |
| `-q, --quiet` | Suppress banner and progress |

## Building

```bash
git clone https://github.com/0x3xp/zonavar.git
cd zonavar
cargo build --release
```

The binary will be at `target/release/zonavar`.

## License

MIT
