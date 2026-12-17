"""In-scope endpoint discovery engine package (V1.2).

Provides static HTML link/form/parameter extraction and conservative,
scope-enforced asynchronous endpoint discovery.
"""

from __future__ import annotations

from sarabx.discovery.crawler import (
    DiscoveryConfig,
    DiscoveryResult,
    EndpointDiscoveryEngine,
)
from sarabx.discovery.parser import (
    DiscoveredForm,
    FormField,
    ParsedPage,
    canonical_endpoint_url,
    extract_query_parameters,
    is_static_asset_url,
    normalize_url,
    parse_html_inventory,
    parse_robots_txt,
)

__all__ = [
    "DiscoveredForm",
    "DiscoveryConfig",
    "DiscoveryResult",
    "EndpointDiscoveryEngine",
    "FormField",
    "ParsedPage",
    "canonical_endpoint_url",
    "extract_query_parameters",
    "is_static_asset_url",
    "normalize_url",
    "parse_html_inventory",
    "parse_robots_txt",
]
