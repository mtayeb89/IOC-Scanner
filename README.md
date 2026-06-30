# IOC Scanner
A Python command-line tool for **DFIR (Digital Forensics & Incident Response)** and **Threat Hunting** that recursively scans a folder for **Indicators of Compromise (IOCs)**.

**Copyright (c) Mahmoud Eltayeb**
---

## What It Detects

| IOC Type | Description |
|---|---|
| **Suspicious hashes** | MD5 / SHA1 / SHA256 file hashes compared against a known-malicious hash list |
| **Known malicious domains** | Domain names found in text compared against a domain blocklist |
| **IP addresses** | IPv4 addresses found in logs, configs, or scripts |
| **Email addresses** | Standard email address patterns |
| **Bitcoin wallets** | Legacy (`1...`), P2SH (`3...`), and Bech32 (`bc1...`) BTC addresses |
| **API keys** | Generic `api_key=`, `secret_key=`, `access_token=`, `auth_token=` style assignments |
| **AWS keys** | AWS Access Key IDs (`AKIA…` / `ASIA…`) and 40-character AWS Secret Access Keys |
| **JWT tokens** | JSON Web Tokens (`eyJ...`.`eyJ...`.`signature` format) |

The scanner walks a target directory **recursively**, hashes every file it can read, and scans text-based files for the regex patterns above. Any match against a user-supplied "known bad" hash or domain list is flagged as a **confirmed match**.

---

## Requirements

- Python 3.8 or newer
- No third-party dependencies — uses only the Python standard library (`hashlib`, `re`, `os`, `json`, `csv`, `argparse`, `dataclasses`, `pathlib`, `datetime`)

---

## Project Structure

```
ioc-scanner/
├── ioc_scanner.py            # Main program (entry point)
├── README.md                 # This file
├── LICENSE                   # MIT license, copyright Mahmoud Eltayeb
└── sample_data/
    ├── bad_hashes.txt        # Example known-bad hash list
    ├── bad_domains.txt       # Example known-bad domain list
    └── test_folder/
        └── connection.log    # Example log file containing sample IOCs
```

---

## Installation

No installation is required beyond having Python 3.8+ available.

```bash
git clone <your-repo-url>
cd ioc-scanner
python3 ioc_scanner.py --help
```

---

## Usage

### Basic scan

```bash
python3 ioc_scanner.py /path/to/folder
```

This scans the folder recursively, prints a console summary, and writes a JSON report named `ioc_report_<timestamp>.json` to the current directory.

### Scan with known-bad hash and domain lists

```bash
python3 ioc_scanner.py /path/to/folder \
    --bad-hashes sample_data/bad_hashes.txt \
    --bad-domains sample_data/bad_domains.txt
```

Hash and domain list files are plain text, **one entry per line**. Lines starting with `#` are treated as comments and ignored.

### Custom output paths

```bash
python3 ioc_scanner.py /path/to/folder \
    --output results/report.json \
    --csv results/report.csv
```

### Quiet mode (no console summary, only files written)

```bash
python3 ioc_scanner.py /path/to/folder --quiet
```

### Full CLI reference

```bash
python3 ioc_scanner.py --help
```

```
positional arguments:
  target                Path to the folder to scan (scanned recursively).

options:
  -h, --help                show this help message and exit
  --bad-hashes BAD_HASHES   Path to a text file with known-malicious hashes (one per line)
  --bad-domains BAD_DOMAINS Path to a text file with known-malicious domains (one per line)
  --output OUTPUT, -o OUTPUT  Path to write a JSON report
  --csv CSV                 Optional path to also write a CSV report
  --quiet, -q                Suppress the console summary
  --version                  Show program's version number and exit
```

---

## Example

Using the included sample data:

```bash
python3 ioc_scanner.py sample_data/test_folder \
    --bad-hashes sample_data/bad_hashes.txt \
    --bad-domains sample_data/bad_domains.txt
```

Sample console output:

```
======================================================================
  IOC SCANNER REPORT
  Copyright (c) Mahmoud Eltayeb
======================================================================
Target directory : sample_data/test_folder
Started at       : 2026-06-30T09:44:11+00:00
Finished at      : 2026-06-30T09:44:11+00:00
Files scanned    : 1
Files skipped    : 0
Total findings   : 9
----------------------------------------------------------------------
Findings by type:
  ipv4                      : 2
  domain                    : 2
  email                     : 1
  btc_wallet                : 1
  aws_access_key            : 1
  generic_api_key           : 1
  jwt_token                 : 1
----------------------------------------------------------------------
!!! 1 CONFIRMED MATCHES against known-bad lists !!!
  [domain] malicious-c2-server.example  <-  sample_data/test_folder/connection.log
======================================================================

[+] JSON report written to: ioc_report_20260630T094411Z.json
```

---

## Output Format

### JSON report

```json
{
  "scan_target": "sample_data/test_folder",
  "started_at": "2026-06-30T09:44:11+00:00",
  "finished_at": "2026-06-30T09:44:11+00:00",
  "files_scanned": 1,
  "files_skipped": 0,
  "findings": [
    {
      "ioc_type": "domain",
      "value": "malicious-c2-server.example",
      "file_path": "sample_data/test_folder/connection.log",
      "matched_blocklist": true
    }
  ]
}
```

### CSV report

| ioc_type | value | file_path | matched_blocklist |
|---|---|---|---|
| domain | malicious-c2-server.example | sample_data/test_folder/connection.log | True |

---

## How It Works

1. **Directory traversal** — `os.walk()` recursively visits every file under the target folder.
2. **Hashing** — Every readable file is streamed in 64 KB chunks through MD5, SHA1, and SHA256 simultaneously (no need to load the whole file into memory). If `--bad-hashes` is supplied, each computed hash is compared against the blocklist set.
3. **Text scanning** — Files are skipped from text scanning if they have a known binary extension (`.exe`, `.zip`, `.png`, etc.) or exceed 25 MB; otherwise their content is decoded as UTF-8 (errors ignored) and matched against each IOC regex pattern in `PATTERNS`.
4. **Blocklist correlation** — Domains found in text are checked against `--bad-domains`; hashes are checked against `--bad-hashes`. Matches are marked `matched_blocklist: true`.
5. **Reporting** — Results are aggregated into a `ScanReport`, printed as a console summary, and exported to JSON (always) and optionally CSV.

---

## Limitations & Notes

- This is a **static, signature/regex-based** scanner — it does not perform sandboxing, behavioral analysis, or YARA rule matching.
- Regex-based detection (especially generic API keys and AWS secret keys) can produce **false positives**; always triage findings manually before taking action.
- The AWS Secret Access Key pattern matches any 40-character base64-like string, which is intentionally broad — review hits in context.
- For large environments, supply curated, up-to-date threat-intel feeds (e.g., from MISP, AlienVault OTX, or VirusTotal) as the `--bad-hashes` / `--bad-domains` input files.
- This tool reads files; it does not modify, quarantine, or delete anything on disk.

---

## Extending the Scanner

The tool is intentionally modular:

- Add a new IOC type by adding an entry to the `PATTERNS` dictionary in `ioc_scanner.py`.
- Add new blocklist sources by extending `load_lines_as_set()` and wiring them into `IOCScanner.__init__`.
- Add new output formats by writing a new `write_*_report()` function.

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

**Copyright (c) Mahmoud Eltayeb**
