from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path


HTML = Path(__file__).resolve().parents[1] / "index.html"


class Inventory(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.in_title = False
        self.title_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_dict = dict(attrs)
        if attrs_dict.get("id"):
            self.ids.append(attrs_dict["id"] or "")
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
    parser = Inventory()
    parser.feed(source)
    if len(parser.ids) != len(set(parser.ids)):
        raise SystemExit("HTML contains duplicate IDs")
    if "PACA++" not in "".join(parser.title_text):
        raise SystemExit("Page title is missing")
    ids = set(parser.ids)
    referenced = set(re.findall(r'\$\(["\']#([A-Za-z][A-Za-z0-9_-]*)["\']\)', source))
    missing = sorted(referenced - ids)
    if missing:
        raise SystemExit(f"JavaScript selectors have no matching element IDs: {missing}")
    required = {"alertList", "triageBtn", "workloads", "policies", "incidentList", "resetBtn", "pane-assessment"}
    if not required.issubset(ids):
        raise SystemExit(f"Interactive controls missing: {sorted(required - ids)}")
    if source.count('data-page="assessment"') != 1 or "NO COMPARATIVE CLAIM" not in source:
        raise SystemExit("Effectiveness and evidence section is missing or duplicated")
    if "synthetic counts and alerts are not telemetry or measured effectiveness" not in source.lower():
        raise SystemExit("Synthetic dashboard metrics must not be presented as measured effectiveness")
    if "does not detect prompt injection" not in source.lower():
        raise SystemExit("Prompt-injection detection limitation must remain explicit")
    if 'finding:"prompt_injection"' in source or 'finding:"sensitive_data_exposure_attempt"' in source:
        raise SystemExit("Unsupported threat categories must not appear as detected alert findings")
    for label in ("Microsoft Security Copilot", "Palo Alto Prisma AIRS", "NIST AI RMF", "OWASP Agent Control Standard"):
        if label not in source:
            raise SystemExit(f"Industry assessment reference is missing: {label}")
    if "Run illustrative triage" not in source or "No model call or response action occurred" not in source:
        raise SystemExit("Triage must remain clearly labeled as illustrative")
    print(f"HTML structure, {len(referenced)} ID bindings, evidence disclosures and assessment references are consistent.")


if __name__ == "__main__":
    main()

