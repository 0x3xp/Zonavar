# Zonavar Wiki

Complete documentation for the Zonavar subdomain takeover detection and validation framework.

---

## Table of Contents

- [Overview](#overview)
- [Installation](#installation)
- [Architecture](#architecture)
- [Commands](#commands)
  - [scan](#scan-command)
  - [enum](#enum-command)
- [Flags Reference](#flags-reference)
- [Input Formats](#input-formats)
- [Output Formats](#output-formats)
- [TUI Dashboard](#tui-dashboard)
- [Detection Pipeline](#detection-pipeline)
  - [DNS Resolution & CNAME Chaining](#dns-resolution--cname-chaining)
  - [Service Fingerprinting](#service-fingerprinting)
  - [HTTP Validation](#http-validation)
  - [TLS Certificate Analysis](#tls-certificate-analysis)
- [Subdomain Enumeration](#subdomain-enumeration)
- [Fingerprint Database](#fingerprint-database)
- [Supported Services](#supported-services)
- [Scope Filtering](#scope-filtering)
- [Performance Tuning](#performance-tuning)
- [Understanding Results](#understanding-results)
- [Examples](#examples)

---

## Overview

Zonavar is designed for security professionals conducting subdomain takeover assessments. It automates the full pipeline:

1. **Enumerate** subdomains for given root domains (via Certificate Transparency logs)
2. **Resolve** DNS records and follow CNAME chains
3. **Detect** dangling DNS records (NXDOMAIN on CNAME targets, missing A records)
4. **Fingerprint** cloud services from CNAME targets (40+ services)
5. **Validate** takeover conditions via HTTP response body matching
6. **Analyze** TLS certificates for expiry, hostname mismatch, and self-signed issues
7. **Report** results in multiple formats with an interactive TUI

---

## Installation

### From Source

```bash
git clone https://github.com/0x3xp/zonavar.git
cd zonavar
cargo build --release
sudo cp target/release/zonavar /usr/local/bin/
```

### With Cargo

```bash
cargo install --path .
```

### Requirements

- Rust 1.75+ (2021 edition)
- Network access for DNS resolution and HTTP probing
- Network access to crt.sh for subdomain enumeration (enum command)

---

## Architecture

```
                    ┌──────────────────────┐
                    │     Input Layer      │
                    │  CLI args / file /   │
                    │     stdin pipe       │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │  Subdomain Enum      │
                    │  (enum command only)  │
                    │  crt.sh CT logs      │
                    └──────────┬───────────┘
                               │
              ┌────────────────▼────────────────┐
              │        Concurrent Scanner       │
              │   tokio async + buffer_unordered│
              └────────────────┬────────────────┘
                               │
         ┌─────────────┬───────┴───────┬─────────────┐
         ▼             ▼               ▼             ▼
   ┌───────────┐ ┌───────────┐ ┌───────────┐ ┌───────────┐
   │    DNS    │ │ Fingerprint│ │   HTTP    │ │    TLS    │
   │ Resolver  │ │  Matcher   │ │ Validator │ │ Analyzer  │
   │           │ │            │ │           │ │           │
   │ CNAME     │ │ 40+ cloud  │ │ Body match│ │ Cert      │
   │ chaining  │ │ services   │ │ for claim │ │ validity  │
   │ NXDOMAIN  │ │ NXDOMAIN   │ │ markers   │ │ mismatch  │
   │ detection │ │ vuln check │ │           │ │ self-sign │
   └─────┬─────┘ └─────┬─────┘ └─────┬─────┘ └─────┬─────┘
         └─────────────┴───────┬─────┴─────────────┘
                               │
                    ┌──────────▼───────────┐
                    │    Output Layer      │
                    │  stdout / JSON / CSV │
                    │  TUI dashboard       │
                    └──────────────────────┘
```

### Module Structure

| Module | File | Purpose |
|--------|------|---------|
| `arguments` | `src/engine/arguments.rs` | CLI argument parsing with clap |
| `banner` | `src/engine/banner.rs` | Gradient ASCII art banner |
| `dns` | `src/engine/dns.rs` | DNS resolution, CNAME chain following |
| `fingerprint` | `src/engine/fingerprint.rs` | Service fingerprint matching |
| `http` | `src/engine/http.rs` | HTTP client for body fetching |
| `input` | `src/engine/input.rs` | Input parsing and normalization |
| `output` | `src/engine/output.rs` | JSON, CSV, TXT output writers |
| `scan` | `src/engine/scan.rs` | Core scan pipeline per target |
| `subdomain` | `src/engine/subdomain.rs` | Subdomain enumeration via crt.sh |
| `tls` | `src/engine/tls.rs` | TLS certificate analysis |
| `tui` | `src/engine/tui.rs` | Interactive terminal dashboard |

---

## Commands

### scan Command

Scan known subdomains/domains for takeover vulnerabilities.

```bash
zonavar scan [OPTIONS] [TARGET]
```

**Arguments:**
- `TARGET` — Single domain or subdomain to scan

**Options:**
| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--list <FILE>` | `-l` | File with targets (one per line) | — |
| `--scope <FILE>` | — | Only scan subdomains matching these root domains | — |
| `--json` | — | Output JSON to stdout | false |
| `--output <FILE>` | `-o` | Write results to file (format from extension) | — |
| `--concurrency <N>` | `-c` | Number of concurrent scans | 50 |
| `--tls` | — | Enable TLS certificate analysis | false |
| `--findings-only` | — | Only show vulnerable results | false |
| `--tui` | — | Launch interactive TUI dashboard | false |
| `--timeout <SECS>` | — | Timeout per probe in seconds | 10 |
| `--verbose` | `-v` | Increase verbosity (-v, -vv, -vvv) | 0 |
| `--quiet` | `-q` | Suppress banner and progress | false |
| `--format <FMT>` | — | Output format: txt, json, csv | txt |

**Examples:**

```bash
# Single target
zonavar scan blog.example.com

# From file with TLS analysis
zonavar scan -l subdomains.txt --tls

# JSON output to file
zonavar scan -l targets.txt --json -o results.json

# Quiet mode, findings only, CSV output
zonavar scan -l targets.txt -q --findings-only -o findings.csv

# High concurrency with TUI
zonavar scan -l targets.txt -c 100 --tls --tui
```

### enum Command

Enumerate subdomains for root domains using Certificate Transparency logs, then scan all discovered subdomains.

```bash
zonavar enum [OPTIONS] [DOMAIN]
```

**Arguments:**
- `DOMAIN` — Single root domain to enumerate

**Options:**
Same as `scan`, but `--list` and the positional argument accept root domains instead of subdomains.

**Examples:**

```bash
# Enumerate and scan one domain
zonavar enum example.com --tls

# Multiple domains from file
zonavar enum -l domains.txt --tui --tls -o report.json

# Quiet JSON output
zonavar enum -l domains.txt -q --json > results.json
```

---

## Flags Reference

### Input Flags

| Flag | Description |
|------|-------------|
| `TARGET` (positional) | Single domain/subdomain |
| `-l, --list <FILE>` | File with targets, one per line. Comments (#), URLs, ports, wildcards are stripped |
| `--scope <FILE>` | Scope file: only targets matching these root domains are scanned |

### Output Flags

| Flag | Description |
|------|-------------|
| `--json` | Print JSON to stdout |
| `-o, --output <FILE>` | Write to file. Format detected from extension: `.json`, `.csv`, `.txt` |
| `--format <FMT>` | Explicit format when `-o` has no recognizable extension |
| `--findings-only` | Suppress clean/negative results |
| `-q, --quiet` | No banner, no progress bar, no summary box |

### Scan Flags

| Flag | Description |
|------|-------------|
| `-c, --concurrency <N>` | Parallel scan tasks (default: 50) |
| `--tls` | Perform TLS certificate analysis on each target |
| `--timeout <SECS>` | Per-probe timeout (default: 10) |

### Display Flags

| Flag | Description |
|------|-------------|
| `--tui` | Interactive terminal UI with live results |
| `-v, --verbose` | Enable tracing: `-v` info, `-vv` debug, `-vvv` trace |

---

## Input Formats

The input file (`-l`) accepts one target per line with automatic normalization:

```
# Comments are ignored
example.com
https://sub.example.com/path?query=1  → sub.example.com
http://user@host.example.com:8443     → host.example.com
HOST.EXAMPLE.COM.                     → host.example.com
*.wild.example.com                    → (skipped)
```

**Rules:**
- Lines starting with `#` are comments
- URL schemes, paths, query strings, fragments are stripped
- `user@` prefixes and `:port` suffixes are removed
- Trailing dots are removed
- Everything is lowercased
- Wildcard entries (`*.`) are skipped
- Duplicates are removed (first occurrence kept)

Stdin piping is also supported:

```bash
cat subdomains.txt | zonavar scan
subfinder -d example.com | zonavar scan --tls
```

---

## Output Formats

### JSON (`--json` or `-o results.json`)

```json
[
  {
    "subdomain": "old.example.com",
    "dns_summary": "NXDOMAIN after old-app.azurewebsites.net",
    "finding": {
      "service": "Azure Web Apps",
      "target": "old-app.azurewebsites.net",
      "status": "Potential",
      "reason": "CNAME target old-app.azurewebsites.net does not exist (NXDOMAIN)"
    },
    "tls": {
      "has_tls": false,
      "cert_expired": false,
      "cert_mismatch": false,
      "cert_self_signed": false
    },
    "cname_chain": ["old-app.azurewebsites.net"]
  }
]
```

### CSV (`-o results.csv`)

```
subdomain,status,service,cname_target,reason,has_tls,cert_subject,cert_expired,cert_mismatch,cert_self_signed
old.example.com,POTENTIAL,Azure Web Apps,old-app.azurewebsites.net,CNAME target...,false,,false,false,false
```

### Plain Text (default or `-o results.txt`)

```
old.example.com                    [POTENTIAL] Azure Web Apps via old-app.azurewebsites.net (CNAME target does not exist)
```

---

## TUI Dashboard

Launch with `--tui` on any command. The TUI provides three views:

### Results View (Tab 1)

| Column | Description |
|--------|-------------|
| Subdomain | The scanned target |
| Status | LIKELY, POTENTIAL, DANGLING, NXDOMAIN, or CLEAN |
| Service | Matched cloud service (if any) |
| CNAME Target | End of the CNAME chain |
| TLS | OK, EXPIRED, MISMATCH, SELF-SIGN, or - |

### TLS Analysis View (Tab 2)

Shows certificate details for all targets with TLS:
- Subject CN
- Issuer
- Expiry date
- Issues (expired, mismatched, self-signed)

### Statistics View (Tab 3)

Aggregate counts:
- Total scanned, findings, LIKELY, POTENTIAL
- Dangling CNAMEs, NXDOMAIN
- TLS certificate stats

### TUI Keybindings

| Key | Action |
|-----|--------|
| `Tab` / `Shift+Tab` | Switch between views |
| `j` / `k` / `↑` / `↓` | Scroll results |
| `g` / `G` | Jump to top / bottom |
| `1` | Filter: show all |
| `2` | Filter: findings only |
| `3` | Filter: TLS issues only |
| `4` | Filter: dangling DNS only |
| `q` / `Esc` | Quit (after scan completes) |

---

## Detection Pipeline

### DNS Resolution & CNAME Chaining

For each target, Zonavar:

1. Queries the CNAME record
2. Follows the CNAME chain hop by hop (up to 10 hops, detecting loops)
3. Checks if the final name in the chain resolves to an A/AAAA record
4. Classifies the outcome:
   - **NXDOMAIN with CNAME chain** — The CNAME target doesn't exist. Potential takeover if the service allows re-registration
   - **Dangling CNAME** — Chain ends at a name with no IP address
   - **Resolved** — Normal resolution, check fingerprint for the service

### Service Fingerprinting

Each CNAME target is matched against the fingerprint database (`fingerprints/services.toml`). A fingerprint defines:

- `cname_suffixes` — Domain patterns identifying the service (e.g., `azurewebsites.net`)
- `nxdomain_vulnerable` — Whether NXDOMAIN alone indicates takeover risk
- `http_body_match` — String in the HTTP body confirming an unclaimed resource

**Status levels:**

| Status | Meaning |
|--------|---------|
| `LIKELY` | HTTP body contains the unclaimed-resource marker. High confidence |
| `POTENTIAL` | NXDOMAIN on a service known to be vulnerable. Needs manual verification |
| `NEEDS-HTTP` | Service recognized; waiting for HTTP check |
| `not confirmed` | HTTP body did not contain the expected marker |

### HTTP Validation

When a service has an `http_body_match` fingerprint, Zonavar:

1. Fetches the page over HTTPS (falls back to HTTP)
2. Reads up to 64 KB of the response body
3. Searches for the unclaimed-resource marker string
4. Upgrades the finding to LIKELY if found, or downgrades to "not confirmed"

This avoids false positives from services that return valid pages for all hostnames.

### TLS Certificate Analysis

When `--tls` is enabled, Zonavar connects to port 443 and:

1. **Strict handshake** — Attempts a standard TLS connection to detect verification errors:
   - Certificate hostname mismatch (CertNotValidForName)
   - Certificate expiry
   - Self-signed / unknown issuer
2. **Permissive handshake** — Connects without verification to read the actual certificate
3. **Certificate parsing** — Extracts subject, issuer, validity dates using x509-parser

TLS issues are strong takeover indicators: a mismatched or expired certificate on a CNAME target often means the original owner abandoned the resource.

---

## Subdomain Enumeration

The `enum` command discovers subdomains using Certificate Transparency (CT) logs via crt.sh:

1. Queries `crt.sh/?q=%25.<domain>&output=json`
2. Parses all `name_value` entries from CT log certificates
3. Deduplicates, removes wildcards, validates against the root domain
4. Feeds all discovered subdomains into the scan pipeline

**Limitations:**
- Only finds subdomains that have had TLS certificates issued
- Rate-limited by crt.sh's API
- Does not perform DNS brute-forcing (by design — reduces noise)

---

## Fingerprint Database

Located at `fingerprints/services.toml`, compiled into the binary at build time.

### Format

```toml
[[service]]
name = "Service Name"
cname_suffixes = ["suffix1.com", "suffix2.com"]
nxdomain_vulnerable = true
http_body_match = "error page marker string"
```

### Fields

| Field | Required | Description |
|-------|----------|-------------|
| `name` | Yes | Human-readable service name |
| `cname_suffixes` | Yes | Domain suffixes that identify this service |
| `nxdomain_vulnerable` | Yes | If true, NXDOMAIN alone signals risk |
| `http_body_match` | No | String in HTTP body confirming unclaimed resource |

### Adding Custom Fingerprints

Edit `fingerprints/services.toml` and rebuild:

```toml
[[service]]
name = "My Internal Service"
cname_suffixes = ["apps.internal.com"]
nxdomain_vulnerable = true
http_body_match = "Application not found"
```

---

## Supported Services

| Service | CNAME Suffix | Detection Method |
|---------|-------------|------------------|
| GitHub Pages | github.io | HTTP body |
| Heroku | herokuapp.com, herokussl.com, herokudns.com | HTTP body |
| AWS S3 | s3.amazonaws.com + regional | HTTP body |
| AWS Elastic Beanstalk | elasticbeanstalk.com | NXDOMAIN |
| AWS CloudFront | cloudfront.net | HTTP body |
| AWS ELB | elb.amazonaws.com | NXDOMAIN |
| Azure Web Apps | azurewebsites.net | NXDOMAIN |
| Azure Cloud Services | cloudapp.net, cloudapp.azure.com | NXDOMAIN |
| Azure Traffic Manager | trafficmanager.net | NXDOMAIN |
| Azure Blob Storage | blob.core.windows.net | NXDOMAIN |
| Azure CDN | azureedge.net | NXDOMAIN |
| Azure Front Door | azurefd.net | NXDOMAIN |
| Azure API Management | azure-api.net | NXDOMAIN |
| Google Cloud Storage | storage.googleapis.com | HTTP body |
| Google App Engine | appspot.com | HTTP body |
| Firebase Hosting | firebaseapp.com, web.app | HTTP body |
| Shopify | myshopify.com | HTTP body |
| Fastly | fastly.net, fastlylb.net | HTTP body |
| Netlify | netlify.app, netlify.com | HTTP body |
| Vercel | vercel.app, now.sh | HTTP body |
| Pantheon | pantheonsite.io | HTTP body |
| Tumblr | domains.tumblr.com | HTTP body |
| WordPress.com | wordpress.com | HTTP body |
| Zendesk | zendesk.com | HTTP body |
| Ghost | ghost.io | HTTP body |
| Surge.sh | surge.sh | HTTP body |
| Fly.io | fly.dev, edgeapp.net | HTTP body |
| Render | onrender.com | HTTP body |
| Bitbucket | bitbucket.io | HTTP body |
| Unbounce | unbouncepages.com | HTTP body |
| HubSpot | sites.hubspot.net, hs-sites.com | HTTP body |
| Squarespace | squarespace.com | HTTP body |
| Strikingly | s.strikinglydns.com | HTTP body |
| Webflow | proxy.webflow.com | HTTP body |
| Tilda | tilda.ws | HTTP body |
| Readme.io | readme.io | HTTP body |
| Canny | cname.canny.io | HTTP body |
| Smartling | smartling.com | HTTP body |
| Anima | animaapp.io | HTTP body |
| Agile CRM | agilecrm.com | HTTP body |
| DigitalOcean Spaces | digitaloceanspaces.com | HTTP body |
| Kinsta | kinsta.cloud | HTTP body |
| LaunchRock | launchrock.com | HTTP body |
| Cargo Collective | cargocollective.com | HTTP body |

---

## Scope Filtering

The `--scope` flag restricts scanning to subdomains that belong to specified root domains:

```bash
# scope.txt
example.com
corp.example.com
```

```bash
zonavar scan -l all-subdomains.txt --scope scope.txt
```

A target `foo.example.com` matches `example.com`. A target `bar.other.com` is excluded.

---

## Performance Tuning

| Scenario | Recommended Flags |
|----------|-------------------|
| Quick recon, many targets | `-c 100 -q --findings-only` |
| Thorough assessment | `--tls -c 50 -o report.json` |
| Large-scale enum | `enum -l domains.txt -c 30 --tls -o full.json` |
| CI/CD integration | `-q --json --findings-only` |
| Interactive assessment | `--tui --tls` |

### Concurrency Guidelines

- **50** (default) — Good balance for most networks
- **100-200** — Fast scanning on stable connections; may trigger rate limits
- **10-30** — Conservative; use for sensitive targets or slow networks

### Timeout

Default is 10 seconds per probe. Increase for high-latency targets:

```bash
zonavar scan -l targets.txt --timeout 30
```

---

## Understanding Results

### Status Severity

| Status | Severity | Action Required |
|--------|----------|-----------------|
| **LIKELY** | Critical | Immediate investigation. HTTP body confirms unclaimed resource |
| **POTENTIAL** | High | Manual verification needed. NXDOMAIN on a known-vulnerable service |
| **DANGLING** | Medium | CNAME chain ends at a name with no IP. May indicate abandoned infrastructure |
| **NXDOMAIN** | Low | CNAME target doesn't exist but service not in fingerprint database |
| **CLEAN** | None | Normal resolution, no takeover indicators |

### TLS Issues

| Issue | Meaning |
|-------|---------|
| **EXPIRED** | Certificate has expired — often indicates abandoned infrastructure |
| **MISMATCH** | Certificate doesn't match the hostname — resource may be re-assignable |
| **SELF-SIGNED** | Self-signed certificate — unusual for production, may indicate test/abandoned setup |

---

## Examples

### Bug Bounty Workflow

```bash
# 1. Prepare target list
echo "target.com" > domains.txt

# 2. Enumerate and scan with full analysis
zonavar enum -l domains.txt --tls --tui -o findings.json

# 3. Review LIKELY findings
cat findings.json | jq '[.[] | select(.finding.status == "Likely")]'
```

### CI/CD Integration

```bash
zonavar scan -l monitored-subdomains.txt -q --json --findings-only | \
  jq -e 'length == 0' || echo "ALERT: Subdomain takeover findings detected"
```

### Pipeline with Other Tools

```bash
# subfinder → zonavar
subfinder -d example.com -silent | zonavar scan --tls --findings-only

# amass → zonavar
amass enum -d example.com -o subs.txt
zonavar scan -l subs.txt --tls -o report.json
```

---

## Disclaimer

Zonavar is intended for authorized security testing and research only. Always obtain proper authorization before scanning domains you do not own. The authors are not responsible for misuse.
