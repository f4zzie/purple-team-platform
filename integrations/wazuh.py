"""Wazuh: alerts and archived events from the indexer, agent status from the manager API.

Both generations are read. Wazuh 4.x writes `wazuh-alerts-*` and, with archives on, `wazuh-archives-*`. Wazuh 5.x
writes every decoded event to `wazuh-events-v5-*` and every rule match, a finding, to `wazuh-findings-v5-*`, in the
Wazuh Common Schema. An index that does not exist is skipped, so one configuration serves either version.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlsplit

from integrations.http import OutboundError, SafeClient

PAGE = 500


@dataclass(frozen=True, slots=True)
class WazuhSettings:
    """Comes from the environment only; the user interface can neither set nor read it."""

    indexer_url: str
    indexer_user: str
    indexer_password: str
    manager_url: str | None = None
    manager_user: str | None = None
    manager_password: str | None = None
    alerts_index: str = "wazuh-alerts-*"
    archives_index: str = "wazuh-archives-*"
    findings_index: str = "wazuh-findings-v5-*"
    events_index: str = "wazuh-events-v5-*"
    ca_file: str | None = None

    def __repr__(self) -> str:
        return f"WazuhSettings(indexer_url={self.indexer_url!r})"


class WazuhClient:
    def __init__(self, settings: WazuhSettings, http: SafeClient | None = None):
        self._s = settings
        hosts = [urlsplit(u).netloc for u in (settings.indexer_url, settings.manager_url) if u]
        # A lab SIEM lives on a private address. The host is fixed by configuration, never by a request.
        self._http = http or SafeClient(hosts, allow_private=True, ca_file=settings.ca_file)

    def __enter__(self) -> WazuhClient:
        return self

    def __exit__(self, *_: object) -> None:
        self._http.__exit__()

    def ping(self) -> dict[str, Any]:
        """Name and version of the indexer; raises OutboundError when it cannot be reached."""
        body = self._indexer("GET", "/")
        version = body.get("version")
        return {
            "cluster": str(body.get("cluster_name", "")),
            "version": str(version.get("number", "")) if isinstance(version, dict) else "",
        }

    def alerts(self, host: str, start: datetime, end: datetime, limit: int = 20_000) -> list[dict[str, Any]]:
        """Wazuh 4.x alerts and Wazuh 5.x findings."""
        found = self._search(self._s.alerts_index, _legacy(host, start, end), limit)
        return found + self._search(self._s.findings_index, _common_schema(host, start, end), limit - len(found))

    def archives(self, host: str, start: datetime, end: datetime, limit: int = 20_000) -> list[dict[str, Any]]:
        """All events: 4.x only if the manager writes archives (`logall_json`) and ships them, 5.x always."""
        found = self._search(self._s.archives_index, _legacy(host, start, end), limit)
        return found + self._search(self._s.events_index, _common_schema(host, start, end), limit - len(found))

    def _search(self, index: str, query: dict[str, Any], limit: int) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        while len(found) < limit:
            body = self._indexer("POST", f"/{quote(index, safe='*-,')}/_search?ignore_unavailable=true", query)
            hits = body.get("hits", {}).get("hits") if isinstance(body.get("hits"), dict) else None
            if not isinstance(hits, list):
                raise OutboundError("The indexer's answer has no hits")
            found += [h["_source"] for h in hits if isinstance(h, dict) and isinstance(h.get("_source"), dict)]
            if len(hits) < query["size"]:
                return found
            query["search_after"] = hits[-1]["sort"]
        # A cut-off answer could turn existing telemetry into a false "missing".
        raise OutboundError(f"The indexer holds {limit} or more documents for this host and window; shorten the run")

    def agents(self) -> list[dict[str, str]]:
        """Registered Wazuh agents and whether they are connected."""
        if not (self._s.manager_url and self._s.manager_user and self._s.manager_password):
            raise OutboundError("The Wazuh manager API is not configured")
        base = self._s.manager_url.rstrip("/")
        login = (self._s.manager_user, self._s.manager_password)
        token = self._http.request("POST", f"{base}/security/user/authenticate?raw=true", auth=login).decode().strip()
        raw = self._http.request(
            "GET",
            f"{base}/agents",
            params={"select": "id,name,ip,status,lastKeepAlive", "limit": "500"},
            headers={"Authorization": f"Bearer {token}"},
        )
        items = _object(raw).get("data", {}).get("affected_items", [])
        return [{k: str(a.get(k, "")) for k in ("id", "name", "ip", "status", "lastKeepAlive")} for a in items]

    def _indexer(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
        login = (self._s.indexer_user, self._s.indexer_password)
        return _object(self._http.request(method, self._s.indexer_url.rstrip("/") + path, json=body, auth=login))


def _legacy(host: str, start: datetime, end: datetime) -> dict[str, Any]:
    """Wazuh 4.x documents: `timestamp`, `agent.name`, and the computer name of Windows records."""
    return {
        "size": PAGE,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}},
                    {
                        "bool": {
                            "minimum_should_match": 1,
                            "should": [
                                {"term": {"agent.name": host}},
                                {"term": {"data.win.system.computer": host}},
                            ],
                        }
                    },
                ]
            }
        },
        "sort": [{"timestamp": "asc"}, {"id": "asc"}],
    }


def _common_schema(host: str, start: datetime, end: datetime) -> dict[str, Any]:
    """Wazuh 5.x documents: `@timestamp` and `wazuh.agent.name`. A finding repeats the event's `wazuh.event.id`, so
    the rule sorts the findings of one event."""
    return {
        "size": PAGE,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}},
                    {
                        "bool": {
                            "minimum_should_match": 1,
                            "should": [{"term": {"wazuh.agent.name": host}}, {"term": {"host.name": host}}],
                        }
                    },
                ]
            }
        },
        "sort": [
            {"@timestamp": "asc"},
            {"wazuh.event.id": "asc"},
            {"wazuh.rule.id": {"order": "asc", "unmapped_type": "keyword"}},
        ],
    }


def _object(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise OutboundError("The answer is not JSON") from exc
    if not isinstance(value, dict):
        raise OutboundError("The answer is not a JSON object")
    return value
