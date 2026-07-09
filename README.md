# PentestSuite

A modular, dependency-free toolkit for **authorized** security assessments.
It bundles common reconnaissance, scanning, and reporting building blocks
behind a single CLI and a small, extensible Python API.

> ⚠️ **Authorized use only.** This software is intended for penetration tests
> you are contracted to perform, systems you own, lab environments, and CTF
> competitions. Scanning or probing systems without explicit permission may be
> illegal in your jurisdiction. Every active module refuses to run unless you
> both **define a scope** and **affirm you are authorized** to test it.

## Features

- **Port scanning** — threaded TCP connect scan (no root required).
- **Host discovery** — unprivileged "TCP ping" sweep across a CIDR.
- **DNS enumeration** — forward/reverse resolution + subdomain dictionary sweep.
- **Banner grabbing** — quick service/version fingerprinting.
- **HTTP header audit** — flags missing/weak security headers and info leaks.
- **Directory enumeration** — probes for common web paths and files.
- **Reporting** — text, JSON, or HTML output with severity ranking.
- **Scope enforcement** — a hard authorization gate in front of every module.

Runs on the Python standard library alone (Python 3.10+). No runtime
dependencies.

## Install

```bash
git clone https://github.com/mathyouhunt/coursera-test.git
cd coursera-test
pip install -e .          # installs the `pentestsuite` command
# for tests: pip install -e ".[dev]"
```

You can also run it without installing:

```bash
python -m pentestsuite --help
```

## Authorization model

Nothing scans until you satisfy two conditions:

1. **A non-empty scope** — the set of hosts/CIDRs you may touch. Pass
   `--scope` (repeatable) or a `--scope-file`. If you pass neither, the scope
   defaults to the single target on the command line.
2. **Confirmation** — pass `--i-am-authorized` (or set `"confirmed": true` in a
   scope file) to affirm you have written permission.

Any target outside the scope raises an error before a packet is sent. This
guards against typos and stray copy-pasted targets landing on a live network.

Example scope file (`examples/engagement.example.json`):

```json
{
  "engagement": "ACME external assessment 2026-Q1 — authorization ref #1234",
  "confirmed": true,
  "targets": ["10.10.0.0/24", "app.staging.example.com"]
}
```

## Usage

```bash
# Port scan a single authorized host
pentestsuite portscan 10.10.0.5 --scope 10.10.0.0/24 --i-am-authorized

# Scan a custom port range
pentestsuite portscan 10.10.0.5 -p 1-1024 --scope 10.10.0.0/24 --i-am-authorized

# Discover live hosts in a range
pentestsuite discover 10.10.0.0/24 --scope 10.10.0.0/24 --i-am-authorized

# Enumerate DNS records and subdomains
pentestsuite dns example.com --i-am-authorized

# Audit HTTP security headers
pentestsuite httphdr https://app.staging.example.com \
    --scope-file engagement.json

# Enumerate common web paths and write an HTML report
pentestsuite direnum https://app.staging.example.com \
    --scope-file engagement.json --format html -o report.html
```

Run `pentestsuite --help` for the full option list, and see
[`docs/MODULES.md`](docs/MODULES.md) for per-module details and how to add
your own module.

## Library use

```python
from pentestsuite.core.authorization import Scope
from pentestsuite.core.report import Report
from pentestsuite.modules import PortScanner

scope = Scope.from_targets(["10.10.0.0/24"], confirmed=True)
report = Report(engagement="lab")
for finding in PortScanner(scope).run("10.10.0.5", ports=[22, 80, 443]):
    report.add(finding)
print(report.to_text())
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

The test suite is network-free except for `tests/test_cli.py`, which spins up a
loopback HTTP server on `127.0.0.1`.

## Legal & ethics

You are responsible for complying with all applicable laws and for obtaining
authorization before testing any system. The authors provide this software
"as is" (see [LICENSE](LICENSE)) and accept no liability for misuse.
