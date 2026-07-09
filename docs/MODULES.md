# Modules

Every module enforces the authorized scope before touching a target and yields
`Finding` objects that the reporter aggregates.

| Command    | Class              | What it does                                            |
|------------|--------------------|---------------------------------------------------------|
| `portscan` | `PortScanner`      | TCP connect scan for open ports.                        |
| `discover` | `HostDiscovery`    | Find live hosts in a CIDR via unprivileged TCP probes.  |
| `dns`      | `DnsEnum`          | Forward/reverse resolution + subdomain dictionary sweep.|
| `banner`   | `BannerGrabber`    | Grab service banners for quick fingerprinting.          |
| `httphdr`  | `HttpHeaderAudit`  | Audit HTTP security response headers.                   |
| `direnum`  | `DirEnum`          | Enumerate common web paths (admin panels, backups, …).  |

## Common options

- `-p/--ports "22,80,8000-8100"` — port spec (`portscan`, `banner`).
- `-w/--wordlist PATH` — custom wordlist (`dns`, `direnum`).
- `--timeout SECONDS` — per-connection timeout.
- `--workers N` — max concurrent workers.
- `-f/--format {text,json,html}` and `-o/--output FILE` — reporting.

## Writing a new module

1. Subclass `pentestsuite.modules.base.Module`.
2. Set `name` and `description`.
3. Call `self.authorize(target)` before any network I/O.
4. `yield Finding(...)` for each observation.
5. Register the class in `pentestsuite/modules/__init__.py`'s `REGISTRY`.

```python
from typing import Iterator
from pentestsuite.core.findings import Finding, Severity
from pentestsuite.modules.base import Module


class MyCheck(Module):
    name = "mycheck"
    description = "Example custom module."

    def run(self, target: str, **kwargs) -> Iterator[Finding]:
        self.authorize(target)
        yield Finding(self.name, target, "example finding", Severity.INFO)
```
