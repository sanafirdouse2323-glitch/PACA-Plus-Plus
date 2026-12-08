from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "index.html"
APP_JS = ROOT / "app.js"


class Inventory(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.scripts: list[str] = []
        self.in_title = False
        self.title_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_dict = dict(attrs)
        if attrs_dict.get("id"):
            self.ids.append(attrs_dict["id"] or "")
        if tag == "script":
            self.scripts.append(attrs_dict.get("src") or "")
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_text.append(data)


def main() -> None:
    source = HTML.read_text(encoding="utf-8-sig")
    app = APP_JS.read_text(encoding="utf-8")
    parser = Inventory()
    parser.feed(source)
    if len(parser.ids) != len(set(parser.ids)):
        raise SystemExit("HTML contains duplicate IDs")
    if "PACA++" not in "".join(parser.title_text):
        raise SystemExit("Page title is missing")
    if parser.scripts != ["./app.js"]:
        raise SystemExit("Expected exactly one same-origin external app.js script and no inline scripts")
    ids = set(parser.ids)
    referenced = set(re.findall(r'\$\(["\']#([A-Za-z][A-Za-z0-9_-]*)["\']\)', app))
    missing = sorted(referenced - ids)
    if missing:
        raise SystemExit(f"JavaScript selectors have no matching element IDs: {missing}")
    required = {
        "alertList", "triageBtn", "workloads", "policies", "incidentList", "resetBtn",
        "pane-assessment", "pane-authorize", "pane-data-lab", "pane-audit",
        "runAuthorization", "authResult", "runDlp", "dlpResult", "auditList",
        "overviewActivity", "overviewCoverage", "guidedBtn"
    }
    if not required.issubset(ids):
        raise SystemExit(f"Interactive controls missing: {sorted(required - ids)}")
    if source.count('data-page="assessment"') != 1 or "NO COMPARATIVE CLAIM" not in source:
        raise SystemExit("Evidence and limitations section is missing or duplicated")
    combined = source + app
    if "not live telemetry" not in combined.lower() or "synthetic" not in combined.lower():
        raise SystemExit("Synthetic-data boundary must remain explicit")
    if "does not detect prompt injection" not in combined.lower():
        raise SystemExit("Prompt-injection detection limitation must remain explicit")
    if 'finding:"prompt_injection"' in app or 'finding:"sensitive_data_exposure_attempt"' in app:
        raise SystemExit("Unsupported threat categories must not appear as detected alert findings")
    for label in ("Microsoft Security Copilot", "Palo Alto Prisma AIRS", "NIST AI RMF", "OWASP Agent Control Standard"):
        if label not in source:
            raise SystemExit(f"Industry assessment reference is missing: {label}")
    for label in ("Run illustrative triage", "No model call or response action occurred",
                  "runAuthorization", "runDlp", "policyAction", "containIncident"):
        if label not in combined:
            raise SystemExit(f"Interactive control or disclosure is missing: {label}")
    for forbidden in ("fetch(", "XMLHttpRequest", "WebSocket(", "EventSource(", "sendBeacon(",
                      "localStorage", "sessionStorage", "indexedDB", "document.cookie"):
        if forbidden in app:
            raise SystemExit(f"Public demo must not use network, persistent browser storage or cookies: {forbidden}")
    if 'connect-src \'none\'' not in source or "script-src 'self'" not in source:
        raise SystemExit("Static content security policy must prohibit network connections and load only same-origin scripts")
    if re.search(r'<script(?![^>]*src=)', source, flags=re.IGNORECASE):
        raise SystemExit("Inline scripts are not allowed in the public demo HTML")
    print(f"HTML structure, {len(referenced)} JavaScript ID bindings, local-only boundary and interactive labs are consistent.")


if __name__ == "__main__":
    main()
