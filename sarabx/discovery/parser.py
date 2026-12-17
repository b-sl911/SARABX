"""Pure-stdlib HTML link, form, and parameter extraction for SARABX discovery.

Performs static HTML parsing only (zero JavaScript execution) to inventory
in-scope links, GET/POST forms, and parameter names.
"""

from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field

STATIC_ASSET_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".css",
        ".js",
        ".mjs",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".7z",
        ".mp3",
        ".mp4",
        ".webm",
        ".avi",
        ".mov",
    }
)

IGNORED_INPUT_TYPES: frozenset[str] = frozenset({"submit", "button", "reset", "image"})
SUPPORTED_FORM_METHODS: frozenset[str] = frozenset({"GET", "POST"})


class FormField(BaseModel):
    """Represents a named form input control extracted from HTML."""

    model_config = ConfigDict(frozen=True)

    name: str
    field_type: str = "text"
    default_value: str = ""


class DiscoveredForm(BaseModel):
    """Normalized HTML form endpoint and its parameter inventory."""

    model_config = ConfigDict(frozen=True)

    action_url: str
    method: str = "GET"
    source_url: str
    fields: list[FormField] = Field(default_factory=list)

    @property
    def parameter_names(self) -> list[str]:
        """Return deduplicated, order-preserving parameter names for this form."""
        seen: list[str] = []
        for field in self.fields:
            if field.name not in seen:
                seen.append(field.name)
        return seen


class ParsedPage(BaseModel):
    """Links and forms extracted from a single HTML document."""

    model_config = ConfigDict(frozen=True)

    base_url: str
    links: list[str] = Field(default_factory=list)
    forms: list[DiscoveredForm] = Field(default_factory=list)


def normalize_url(raw_url: str, base_url: str | None = None) -> str | None:
    """Resolve and normalize an HTTP(S) URL, stripping fragments and default ports.

    Returns None for empty, non-HTTP(S), or malformed URLs.
    """
    candidate = raw_url.strip()
    if not candidate or candidate.startswith("#"):
        return None

    resolved = urljoin(base_url, candidate) if base_url else candidate
    parsed = urlsplit(resolved)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return None

    hostname = parsed.hostname
    if not hostname:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None

    host_display = f"[{hostname}]" if ":" in hostname else hostname.lower()
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        netloc = host_display
    else:
        netloc = f"{host_display}:{port}"

    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def canonical_endpoint_url(url: str) -> str:
    """Return the URL without query string or fragment for endpoint deduplication."""
    parsed = urlsplit(url)
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), path, "", ""))


def extract_query_parameters(url: str) -> list[str]:
    """Extract deduplicated query parameter names from a URL."""
    parsed = urlsplit(url)
    names: list[str] = []
    for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
        cleaned = key.strip()
        if cleaned and cleaned not in names:
            names.append(cleaned)
    return names


def is_static_asset_url(url: str) -> bool:
    """Return True if the URL path ends with a known static asset extension."""
    path = urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS)


class _InventoryHTMLParser(HTMLParser):
    """Internal stdlib HTMLParser extracting links, base href, and forms."""

    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.base_url = page_url
        self.raw_links: list[str] = []
        self.forms: list[tuple[str, str, list[FormField]]] = []
        self._active_form: tuple[str, str, list[FormField]] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map: dict[str, str] = {
            k.lower(): (v or "") for k, v in attrs if k
        }

        if tag_lower == "base":
            href = attr_map.get("href", "").strip()
            if href:
                normalized_base = normalize_url(href, self.page_url)
                if normalized_base:
                    self.base_url = normalized_base
            return

        if tag_lower in {"a", "area"}:
            href = attr_map.get("href", "").strip()
            if href:
                self.raw_links.append(href)
            return

        if tag_lower in {"iframe", "frame"}:
            src = attr_map.get("src", "").strip()
            if src:
                self.raw_links.append(src)
            return

        if tag_lower == "form":
            action = attr_map.get("action", "").strip()
            raw_method = attr_map.get("method", "GET").strip().upper()
            method = raw_method if raw_method in SUPPORTED_FORM_METHODS else "GET"
            self._active_form = (action, method, [])
            return

        if self._active_form is not None and tag_lower in {"input", "textarea", "select"}:
            name = attr_map.get("name", "").strip()
            if not name:
                return
            field_type = (
                attr_map.get("type", "text").strip().lower()
                if tag_lower == "input"
                else tag_lower
            )
            if field_type in IGNORED_INPUT_TYPES:
                return
            default_value = attr_map.get("value", "")
            self._active_form[2].append(
                FormField(name=name, field_type=field_type, default_value=default_value)
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._active_form is not None:
            self.forms.append(self._active_form)
            self._active_form = None

    def finalize(self) -> None:
        """Close any unclosed ``<form>`` tag at EOF."""
        if self._active_form is not None:
            self.forms.append(self._active_form)
            self._active_form = None


def parse_html_inventory(html: str, page_url: str) -> ParsedPage:
    """Parse HTML content and return normalized links and form definitions."""
    parser = _InventoryHTMLParser(page_url)
    parser.feed(html)
    parser.close()
    parser.finalize()

    links: list[str] = []
    for raw_link in parser.raw_links:
        normalized = normalize_url(raw_link, parser.base_url)
        if normalized and normalized not in links:
            links.append(normalized)

    discovered_forms: list[DiscoveredForm] = []
    for raw_action, method, fields in parser.forms:
        action_target = raw_action if raw_action else parser.base_url
        action_url = normalize_url(action_target, parser.base_url)
        if not action_url:
            continue
        discovered_forms.append(
            DiscoveredForm(
                action_url=action_url,
                method=method,
                source_url=page_url,
                fields=fields,
            )
        )

    return ParsedPage(base_url=parser.base_url, links=links, forms=discovered_forms)


def parse_robots_txt(robots_text: str, base_url: str) -> list[str]:
    """Extract non-wildcard ``Allow``/``Disallow`` path hints from ``robots.txt``."""
    urls: list[str] = []
    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, value = line.split(":", 1)
        if directive.strip().lower() not in {"allow", "disallow"}:
            continue
        path = value.strip()
        if not path or "*" in path or "$" in path:
            continue
        if not path.startswith("/"):
            path = f"/{path}"
        normalized = normalize_url(path, base_url)
        if normalized and normalized not in urls:
            urls.append(normalized)
    return urls
