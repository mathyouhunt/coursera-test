import json

from pentestsuite.core.findings import Finding, Severity
from pentestsuite.core.report import Report


def make_report():
    r = Report(engagement="demo")
    r.add(Finding("portscan", "10.0.0.1", "Open 22/ssh", Severity.INFO))
    r.add(Finding("httphdr", "10.0.0.1", "Missing CSP", Severity.MEDIUM,
                  detail="No CSP header."))
    r.add(Finding("direnum", "10.0.0.1", "/admin 200", Severity.HIGH,
                  data={"path": "admin", "status": 200}))
    return r


def test_severity_ordering_and_names():
    assert Severity.CRITICAL > Severity.HIGH > Severity.INFO
    assert Severity.from_name("medium") is Severity.MEDIUM
    assert str(Severity.LOW) == "LOW"


def test_sorted_findings_by_severity_desc():
    r = make_report()
    severities = [f.severity for f in r.sorted_findings()]
    assert severities == sorted(severities, reverse=True)
    assert r.sorted_findings()[0].severity is Severity.HIGH


def test_counts():
    counts = make_report().counts()
    assert counts["HIGH"] == 1
    assert counts["MEDIUM"] == 1
    assert counts["INFO"] == 1
    assert counts["CRITICAL"] == 0


def test_json_render_roundtrips():
    payload = json.loads(make_report().to_json())
    assert payload["engagement"] == "demo"
    assert payload["summary"]["HIGH"] == 1
    assert len(payload["findings"]) == 3
    assert payload["findings"][0]["severity"] == "HIGH"


def test_text_render_contains_titles():
    text = make_report().to_text()
    assert "Missing CSP" in text
    assert "[HIGH]" in text


def test_html_render_is_well_formed():
    html = make_report().to_html()
    assert "<!doctype html>" in html
    assert "/admin 200" in html
    assert html.count("<tr>") == 4  # header row + 3 findings
