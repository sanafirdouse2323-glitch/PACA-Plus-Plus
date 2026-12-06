from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "index.html"


class Inventory(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.title = False
        self.in_title = False
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_dict = dict(attrs)
        if "id" in attrs_dict:
            self.ids.append(attrs_dict["id"] or "")
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.text.append(data)


def main() -> None:
    source = HTML.read_text(encoding="utf-8-sig")
    parser = Inventory()
    parser.feed(source)
    if len(parser.ids) != len(set(parser.ids)):
        raise SystemExit("HTML contains duplicate IDs")
    if not "PACA++" in "".join(parser.text):
        raise SystemExit("Page title is missing")
    ids = set(parser.ids)
    referenced = set(re.findall(r'\$\(["\']#([A-Za-z][A-Za-z0-9_-]*)["\']\)', source))
    missing = sorted(referenced - ids)
    if missing:
        raise SystemExit(f"JavaScript selectors have no matching element IDs: {missing}")
    required = {"alertList", "triageBtn", "workloads", "policies", "incidentList", "resetBtn"}
    if not required.issubset(ids):
        raise SystemExit(f"Interactive controls missing: {sorted(required - ids)}")
    if "does not connect to PACA, a database, or a language model" not in source:
        raise SystemExit("Demo simulation limitation must remain explicit")
    if "Run illustrative triage" not in source or "No model call or response action occurred" not in source:
        raise SystemExit("Triage must remain clearly labeled as illustrative")
    print(f"HTML structure and {len(referenced)} ID bindings are consistent.")


if __name__ == "__main__":
    main()

