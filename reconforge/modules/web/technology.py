"""Passive technology hints from headers and bounded HTML metadata."""

from __future__ import annotations

from html.parser import HTMLParser


class _MetadataParser(HTMLParser):
    """Extract passive HTML title and generator hints from a response preview."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.in_title = False
        self.generator = ""
        self.description = ""
        self.keywords = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value or "" for key, value in attrs}
        if tag.lower() == "title":
            self.in_title = True
        if tag.lower() == "meta" and attributes.get("name", "").lower() == "generator":
            self.generator = attributes.get("content", "")[:200]
        if tag.lower() == "meta":
            name = attributes.get("name", "").lower()
            content = attributes.get("content", "")[:500]
            if name == "description" and not self.description:
                self.description = content
            elif name == "keywords" and not self.keywords:
                self.keywords = content

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title and not self.title:
            self.title = data.strip()[:200]


def identify_technologies(
    headers: dict[str, str], body: bytes = b""
) -> list[dict[str, str]]:
    """Return passive hints with explicit confidence and evidence labels."""
    results: list[dict[str, str]] = []
    lower = {key.lower(): value for key, value in headers.items()}
    server = lower.get("server", "").strip()
    if server:
        results.append(
            {"name": server[:200], "evidence": "Server response header", "confidence": "medium"}
        )
    powered_by = lower.get("x-powered-by", "").strip()
    if powered_by:
        results.append(
            {"name": powered_by[:200], "evidence": "X-Powered-By response header", "confidence": "medium"}
        )
    if body and "html" in lower.get("content-type", "").lower():
        parser = _MetadataParser()
        try:
            parser.feed(body.decode("utf-8", errors="replace"))
        except ValueError:
            return results
        if parser.generator:
            results.append(
                {"name": parser.generator, "evidence": "HTML generator metadata", "confidence": "medium"}
            )
        if parser.title:
            results.append(
                {"name": f"Page title: {parser.title}", "evidence": "HTML title element", "confidence": "low"}
            )
    return results


def extract_page_metadata(
    headers: dict[str, str], body: bytes
) -> dict[str, str]:
    """Extract bounded public HTML metadata without following page links."""
    lower = {key.lower(): value for key, value in headers.items()}
    if not body or "html" not in lower.get("content-type", "").lower():
        return {}
    parser = _MetadataParser()
    try:
        parser.feed(body.decode("utf-8", errors="replace"))
    except ValueError:
        return {}
    return {
        key: value
        for key, value in (
            ("title", parser.title),
            ("description", parser.description),
            ("keywords", parser.keywords),
            ("generator", parser.generator),
        )
        if value
    }
