"""In-scope asynchronous endpoint discovery engine for SARABX (V1.2).

Crawls authorized targets conservatively within configured depth, page, and
rate limits to build a deduplicated inventory of URLs, forms, and GET/POST
parameters for downstream XSS and SQLi analysis.
"""

from __future__ import annotations

from collections import deque
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from sarabx.core.exceptions import (
    NetworkError,
    RateLimitError,
    ScopeViolationError,
)
from sarabx.core.logging import get_logger
from sarabx.core.models import EndpointRecord
from sarabx.discovery.parser import (
    DiscoveredForm,
    canonical_endpoint_url,
    extract_query_parameters,
    is_static_asset_url,
    normalize_url,
    parse_html_inventory,
    parse_robots_txt,
)
from sarabx.scanner.emergency_stop import EmergencyStop
from sarabx.scanner.http_client import SafeHttpClient
from sarabx.scanner.scope import ScopeGuard

logger = get_logger("discovery.crawler")


class DiscoveryConfig(BaseModel):
    """Conservative crawl bounds for in-scope endpoint discovery."""

    max_depth: int = Field(default=2, ge=0, le=5)
    max_pages: int = Field(default=50, ge=1, le=1000)
    include_robots_txt: bool = Field(default=True)
    skip_static_extensions: bool = Field(default=True)


class DiscoveryResult(BaseModel):
    """Structured output of an authorized endpoint discovery run."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    target_url: str
    pages_crawled: int
    out_of_scope_skipped: int
    endpoints: list[EndpointRecord] = Field(default_factory=list)
    forms: list[DiscoveredForm] = Field(default_factory=list)
    stopped_reason: str | None = None


def _is_html_content_type(content_type: str) -> bool:
    lowered = content_type.lower()
    if not lowered:
        return True
    return "html" in lowered or "xhtml" in lowered


def _crawl_signature(url: str) -> tuple[str, frozenset[str]]:
    return (canonical_endpoint_url(url), frozenset(extract_query_parameters(url)))


class EndpointDiscoveryEngine:
    """In-scope BFS crawler that inventories endpoints, forms, and parameters."""

    def __init__(
        self,
        http_client: SafeHttpClient,
        scope_guard: ScopeGuard,
        *,
        config: DiscoveryConfig | None = None,
        emergency_stop: EmergencyStop | None = None,
    ) -> None:
        self._http = http_client
        self._scope = scope_guard
        self._config = config or DiscoveryConfig()
        self._emergency_stop = emergency_stop

    def _record_endpoint(
        self,
        registry: dict[tuple[str, str], EndpointRecord],
        *,
        scan_id: str,
        url: str,
        method: str,
        parameters: list[str],
        status_code: int | None = None,
    ) -> None:
        base_url = canonical_endpoint_url(url)
        normalized_method = method.upper()
        key = (normalized_method, base_url)
        path = urlsplit(base_url).path or "/"

        existing = registry.get(key)
        if existing is None:
            dedup_params = list(dict.fromkeys(parameters))
            registry[key] = EndpointRecord(
                scan_id=scan_id,
                url=base_url,
                path=path,
                method=normalized_method,
                parameters=dedup_params,
                status_code=status_code,
            )
            return

        merged_params = list(dict.fromkeys([*existing.parameters, *parameters]))
        updated_status = status_code if status_code is not None else existing.status_code
        registry[key] = existing.model_copy(
            update={"parameters": merged_params, "status_code": updated_status}
        )

    async def _fetch_robots_hints(self, target_url: str) -> list[str]:
        parsed = urlsplit(target_url)
        robots_url = urlunsplit((parsed.scheme, parsed.netloc, "/robots.txt", "", ""))
        if not self._scope.is_in_scope(robots_url):
            return []
        try:
            response = await self._http.get(robots_url)
        except (NetworkError, ScopeViolationError):
            return []
        if response.status_code != 200:
            return []
        return parse_robots_txt(response.text, robots_url)

    async def discover(
        self,
        target_url: str,
        *,
        scan_id: str | None = None,
    ) -> DiscoveryResult:
        """Run an authorized, in-scope discovery crawl starting from ``target_url``."""
        if self._emergency_stop is not None:
            self._emergency_stop.check()

        self._scope.validate_policy()
        self._scope.assert_in_scope(target_url)

        normalized_target = normalize_url(target_url)
        if normalized_target is None:
            raise ScopeViolationError(f"Unable to normalize target URL: {target_url!r}")

        active_scan_id = scan_id or uuid4().hex[:12]
        queue: deque[tuple[str, int]] = deque([(normalized_target, 0)])
        queued_signatures: set[tuple[str, frozenset[str]]] = {_crawl_signature(normalized_target)}

        endpoints_map: dict[tuple[str, str], EndpointRecord] = {}
        discovered_forms: list[DiscoveredForm] = []
        seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()

        pages_crawled = 0
        out_of_scope_skipped = 0
        stopped_reason: str | None = None

        if self._config.include_robots_txt and self._config.max_depth >= 1:
            try:
                robots_urls = await self._fetch_robots_hints(normalized_target)
            except RateLimitError:
                stopped_reason = "rate_limit_reached"
                robots_urls = []

            for hint_url in robots_urls:
                if not self._scope.is_in_scope(hint_url):
                    out_of_scope_skipped += 1
                    continue
                if self._config.skip_static_extensions and is_static_asset_url(hint_url):
                    continue
                sig = _crawl_signature(hint_url)
                if sig not in queued_signatures:
                    queued_signatures.add(sig)
                    queue.append((hint_url, 1))

        while queue and stopped_reason is None:
            if self._emergency_stop is not None:
                self._emergency_stop.check()

            if pages_crawled >= self._config.max_pages:
                stopped_reason = "max_pages_reached"
                break

            current_url, depth = queue.popleft()
            if not self._scope.is_in_scope(current_url):
                out_of_scope_skipped += 1
                continue

            try:
                response = await self._http.get(current_url)
            except RateLimitError:
                stopped_reason = "rate_limit_reached"
                logger.warning("Discovery halted: configured request budget reached.")
                break
            except ScopeViolationError:
                out_of_scope_skipped += 1
                continue
            except NetworkError as exc:
                logger.warning("Skipping %s due to network error: %s", current_url, exc)
                continue

            pages_crawled += 1
            effective_url = normalize_url(response.final_url) or current_url

            self._record_endpoint(
                endpoints_map,
                scan_id=active_scan_id,
                url=effective_url,
                method="GET",
                parameters=extract_query_parameters(effective_url),
                status_code=response.status_code,
            )

            if not _is_html_content_type(response.content_type):
                continue

            parsed_page = parse_html_inventory(response.text, effective_url)

            for link in parsed_page.links:
                if not self._scope.is_in_scope(link):
                    out_of_scope_skipped += 1
                    continue
                if self._config.skip_static_extensions and is_static_asset_url(link):
                    continue

                link_params = extract_query_parameters(link)
                if link_params:
                    self._record_endpoint(
                        endpoints_map,
                        scan_id=active_scan_id,
                        url=link,
                        method="GET",
                        parameters=link_params,
                    )

                if depth < self._config.max_depth:
                    sig = _crawl_signature(link)
                    if sig not in queued_signatures:
                        queued_signatures.add(sig)
                        queue.append((link, depth + 1))

            for form in parsed_page.forms:
                if not self._scope.is_in_scope(form.action_url):
                    out_of_scope_skipped += 1
                    continue

                form_params = list(
                    dict.fromkeys(
                        [*extract_query_parameters(form.action_url), *form.parameter_names]
                    )
                )
                self._record_endpoint(
                    endpoints_map,
                    scan_id=active_scan_id,
                    url=form.action_url,
                    method=form.method,
                    parameters=form_params,
                )

                form_key = (
                    form.method,
                    canonical_endpoint_url(form.action_url),
                    tuple(form.parameter_names),
                )
                if form_key not in seen_forms:
                    seen_forms.add(form_key)
                    discovered_forms.append(form)

        sorted_endpoints = sorted(
            endpoints_map.values(),
            key=lambda ep: (ep.path, ep.method, ep.url),
        )

        return DiscoveryResult(
            scan_id=active_scan_id,
            target_url=normalized_target,
            pages_crawled=pages_crawled,
            out_of_scope_skipped=out_of_scope_skipped,
            endpoints=sorted_endpoints,
            forms=discovered_forms,
            stopped_reason=stopped_reason,
        )
