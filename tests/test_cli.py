"""CLI tests using a local HTTP server (loopback is always in-scope here)."""

import http.server
import json
import threading

import pytest

from pentestsuite.cli import main


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/admin":
            self.send_response(200)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):  # silence
        pass


@pytest.fixture()
def local_server():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address
    server.shutdown()


def test_cli_blocks_without_authorization(capsys, local_server):
    host, port = local_server
    rc = main([
        "httphdr", f"http://{host}:{port}/",
        "--no-banner", "--quiet",
    ])
    assert rc == 3  # authorization failure exit code


def test_cli_httphdr_reports_missing_headers(capsys, local_server, tmp_path):
    host, port = local_server
    out = tmp_path / "report.json"
    rc = main([
        "httphdr", f"http://{host}:{port}/",
        "--scope", host,
        "--i-am-authorized",
        "--no-banner", "--quiet",
        "--format", "json",
        "-o", str(out),
    ])
    assert rc == 0
    report = json.loads(out.read_text())
    titles = [f["title"] for f in report["findings"]]
    assert any("Missing security header" in t for t in titles)


def test_cli_url_target_defaults_scope_to_host(local_server, capsys):
    """A URL target with no explicit --scope should authorize its own host."""
    host, port = local_server
    rc = main([
        "httphdr", f"http://{host}:{port}/",
        "--i-am-authorized",
        "--no-banner", "--quiet",
        "--format", "json",
    ])
    assert rc == 0  # would be 3 if the URL host were not auto-scoped


def test_cli_direnum_finds_admin(local_server, capsys):
    host, port = local_server
    rc = main([
        "direnum", f"http://{host}:{port}/",
        "--scope", host,
        "--i-am-authorized",
        "--no-banner", "--quiet",
        "--format", "json",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    paths = [f["data"].get("path") for f in report["findings"]]
    assert "admin" in paths
