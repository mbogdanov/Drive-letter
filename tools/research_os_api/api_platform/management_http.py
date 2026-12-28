"""HTTP adapter for the API Management Platform.

The adapter is intentionally thin: authentication is delegated to the canonical
Research OS session verifier and execution authority remains the runtime control
plane. This module only maps HTTP requests to management metadata operations.
"""
from __future__ import annotations

import base64
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from tools.research_os_api.api_platform.management_service import ManagementService
from tools.research_os_api.api_platform.sdk_metadata import build_sdk_metadata

RESOURCE_BY_SEGMENT = {
    "organizations": "organizations", "projects": "projects", "applications": "applications",
    "apis": "apis", "versions": "versions", "endpoints": "endpoints", "scopes": "scopes",
    "plans": "plans", "entitlements": "entitlements", "products": "products",
    "routes": "routes", "webhooks": "webhooks",
}
STATUS = {"GET": 200, "POST": 201, "PATCH": 200}
AUDIT_FILTERS = ("resource", "identifier", "action", "outcome")
AUDIT_SAFE_FIELDS = ("actor", "resource", "identifier", "action", "outcome", "timestamp")
AUDIT_QUERY_PARAMS = {*AUDIT_FILTERS, "since", "until", "from", "to", "limit", "offset", "cursor"}
MAX_AUDIT_PAGE = 100
DEFAULT_AUDIT_PAGE = 50
MAX_AUDIT_OFFSET = 1_000_000


def _audit_error(message: str) -> tuple[int, dict[str, Any]]:
    return 400, {"error": "invalid_audit_query", "message": message}


def _parse_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip() or len(value) > 80:
        raise ValueError("timestamp is required")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _encode_cursor(offset: int, fingerprint: str) -> str:
    payload = json.dumps({"v": 1, "offset": offset, "fp": fingerprint},
                         separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str, fingerprint: str, total: int) -> int:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise ValueError("cursor is invalid") from exc
    if (not isinstance(payload, dict) or set(payload) != {"v", "offset", "fp"}
            or payload.get("v") != 1 or not isinstance(payload.get("offset"), int)
            or isinstance(payload.get("offset"), bool) or payload.get("fp") != fingerprint
            or not 0 <= payload["offset"] <= max(total, 0)):
        raise ValueError("cursor is invalid or does not match this query")
    return payload["offset"]



class ManagementHTTP:
    def __init__(self, service: ManagementService, authenticate: Callable[[Any], dict[str, Any] | None]) -> None:
        self.service = service
        self.authenticate = authenticate

    @staticmethod
    def _segments(path: str) -> list[str]:
        parts = [part for part in urlsplit(path).path.split("/") if part]
        if len(parts) < 2 or parts[0:2] != ["platform", "v1"]:
            raise ValueError("management path must use /platform/v1")
        return parts[2:]

    def dispatch(self, method: str, path: str, headers: Any, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        principal = self.authenticate(headers)
        if principal is None:
            return 401, {"error": "invalid_session"}
        if str(principal.get("role") or "").strip().upper() != "OWNER":
            return 403, {"error": "owner_required"}
        actor = str(principal.get("user_id") or principal.get("email") or "unknown")
        method = method.upper()
        parts = self._segments(path)
        body = body or {}
        if not parts:
            return 200, {"service": "research-os-api-management", "namespace": "/platform/v1", "status": "ready"}
        if parts[0] == "sdk-metadata" and method == "GET":
            return 200, build_sdk_metadata()

        # Nested collections.
        if parts[0] == "developer-portal":
            project_id = parts[1] if len(parts) > 1 else str(body.get("project_id", "")).strip()
            if method == "GET":
                return 200, self.service.get("portals", project_id)
            if method in {"POST", "PATCH"}:
                if method == "POST":
                    payload = dict(body); payload["project_id"] = project_id
                    return 201, self.service.create("portals", payload, actor=actor)
                return 200, self.service.update("portals", project_id, body, actor=actor)

        if parts[0] == "applications" and len(parts) >= 3 and parts[2] == "keys":
            application_id = parts[1]
            if len(parts) == 3:
                if method == "GET":
                    values = [value for value in self.service.list("api_keys") if value.get("application_id") == application_id]
                    return 200, {"items": values, "count": len(values)}
                if method == "POST":
                    payload = dict(body); payload["application_id"] = application_id
                    return 201, self.service.create_api_key(payload, actor=actor)
                return 405, {"error": "method_not_allowed"}
            if len(parts) == 4 and method == "GET":
                value = self.service.get("api_keys", parts[3])
                if value.get("application_id") != application_id:
                    return 404, {"error": "not_found"}
                return 200, value
            if len(parts) == 5 and parts[4] in {"revoke", "rotate"}:
                if method != "POST":
                    return 405, {"error": "method_not_allowed"}
                key_id, action = parts[3], parts[4]
                key = self.service.get("api_keys", key_id)
                if key.get("application_id") != application_id:
                    return 404, {"error": "not_found"}
                if action == "revoke":
                    return 200, self.service.revoke_api_key(key_id, actor=actor)
                return 200, self.service.rotate_api_key(key_id, body, actor=actor)
            return 405, {"error": "method_not_allowed"}

        if parts[0] in {"apis", "versions", "plans", "applications", "products", "routes", "webhooks"} and len(parts) == 3:
            parent, identifier, action = parts[0], parts[1], parts[2]
            if action in {"publish", "disable", "enable", "release", "retire", "revoke", "rotate"}:
                if method != "POST":
                    return 405, {"error": "method_not_allowed"}
                return 200, self.service.lifecycle(RESOURCE_BY_SEGMENT[parent], identifier, action, actor=actor)

        if len(parts) == 3 and parts[0] == "apis" and parts[2] == "versions":
            api_id = parts[1]
            if method == "GET":
                values = [value for value in self.service.list("versions") if value.get("api_id") == api_id]
                return 200, {"items": values, "count": len(values)}
            if method == "POST":
                payload = dict(body); payload["api_id"] = api_id
                return 201, self.service.create("versions", payload, actor=actor)

        if len(parts) == 3 and parts[0] == "versions" and parts[2] == "endpoints":
            version_id = parts[1]
            if method == "GET":
                values = [value for value in self.service.list("endpoints") if value.get("version_id") == version_id]
                return 200, {"items": values, "count": len(values)}
            if method == "POST":
                payload = dict(body); payload["version_id"] = version_id
                return 201, self.service.create("endpoints", payload, actor=actor)

        if len(parts) == 3 and parts[0] == "plans" and parts[2] == "entitlements":
            plan_id = parts[1]
            if method == "GET":
                values = [value for value in self.service.list("entitlements") if value.get("plan_id") == plan_id]
                return 200, {"items": values, "count": len(values)}
            if method == "POST":
                payload = dict(body); payload["plan_id"] = plan_id
                return 201, self.service.create("entitlements", payload, actor=actor)

        # Standard resource collection/item operations.
        resource = RESOURCE_BY_SEGMENT.get(parts[0])
        if resource is None:
            if parts[0] in {"usage", "costs"}:
                # Do not present an empty placeholder as a healthy ledger
                # projection. The canonical ResourceControlPlane ledger is
                # not yet connected to this management read model.
                return 503, {
                    "items": [],
                    "count": 0,
                    "source": "runtime-ledger-projection",
                    "status": "NOT_CONFIGURED",
                    "error": "runtime_ledger_projection_unavailable",
                }
            if parts[0] == "audit":
                if len(parts) != 1:
                    return 404, {"error": "not_found"}
                if method != "GET":
                    return 405, {"error": "method_not_allowed"}
                try:
                    return self._audit_query(path, actor)
                except ValueError as exc:
                    return _audit_error(str(exc))
            raise KeyError("unknown management resource")

        if method == "GET" and len(parts) == 1:
            values = self.service.list(resource)
            return 200, {"items": values, "count": len(values)}
        if method == "POST" and len(parts) == 1:
            return 201, self.service.create(resource, body, actor=actor)
        if len(parts) >= 2:
            identifier = parts[1]
            if method == "GET":
                return 200, self.service.get(resource, identifier)
            if method == "PATCH":
                return 200, self.service.update(resource, identifier, body, actor=actor)
        raise KeyError("unsupported management operation")

    def _audit_query(self, path: str, actor: str) -> tuple[int, dict[str, Any]]:
        raw = parse_qs(urlsplit(path).query, keep_blank_values=True, strict_parsing=False)
        unknown = sorted(set(raw) - AUDIT_QUERY_PARAMS)
        if unknown:
            raise ValueError("unsupported audit query parameter: " + unknown[0])
        values: dict[str, str] = {}
        for key, entries in raw.items():
            if len(entries) != 1 or not isinstance(entries[0], str) or not entries[0].strip():
                raise ValueError(f"audit query parameter {key} must have exactly one nonempty value")
            if len(entries[0]) > 256:
                raise ValueError(f"audit query parameter {key} is too long")
            values[key] = entries[0].strip()
        if "from" in values:
            if "since" in values:
                raise ValueError("use either since or from, not both")
            values["since"] = values.pop("from")
        if "to" in values:
            if "until" in values:
                raise ValueError("use either until or to, not both")
            values["until"] = values.pop("to")
        filters = {}
        for key in AUDIT_FILTERS:
            if key in values:
                if any(ord(char) < 32 or ord(char) == 127 for char in values[key]):
                    raise ValueError(f"audit filter {key} contains control characters")
                filters[key] = values[key]
        since = _parse_timestamp(values["since"]) if "since" in values else None
        until = _parse_timestamp(values["until"]) if "until" in values else None
        if since is not None and until is not None and since > until:
            raise ValueError("since must not be after until")
        limit = DEFAULT_AUDIT_PAGE
        if "limit" in values:
            if not values["limit"].isdigit():
                raise ValueError("limit must be an integer")
            limit = int(values["limit"])
            if not 1 <= limit <= MAX_AUDIT_PAGE:
                raise ValueError(f"limit must be between 1 and {MAX_AUDIT_PAGE}")
        offset = 0
        if "offset" in values:
            if not values["offset"].isdigit():
                raise ValueError("offset must be an integer")
            offset = int(values["offset"])
            if not 0 <= offset <= MAX_AUDIT_OFFSET:
                raise ValueError(f"offset must be between 0 and {MAX_AUDIT_OFFSET}")
        if "cursor" in values and "offset" in values:
            raise ValueError("use either cursor or offset, not both")

        fingerprint_source = {
            "actor": actor,
            **filters,
            "since": since.isoformat() if since else None,
            "until": until.isoformat() if until else None,
        }
        fingerprint = hashlib.sha256(
            json.dumps(fingerprint_source, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        filtered: list[tuple[str, int, dict[str, Any]]] = []
        for index, event in enumerate(self.service.store.audit() or []):
            if not isinstance(event, dict):
                continue
            if event.get("owner_id") not in (None, "") and str(event.get("owner_id")) != actor:
                continue
            if event.get("actor") not in (None, "") and str(event.get("actor")) != actor:
                continue
            item = {key: event[key] for key in AUDIT_SAFE_FIELDS
                    if key in event and isinstance(event[key], (str, int, float, bool))}
            if "actor" not in item:
                item["actor"] = actor
            if any(item.get(key) != value for key, value in filters.items()):
                continue
            timestamp = item.get("timestamp")
            if since is not None or until is not None:
                if not isinstance(timestamp, str):
                    continue
                try:
                    moment = _parse_timestamp(timestamp)
                except ValueError:
                    continue
                if since is not None and moment < since:
                    continue
                if until is not None and moment > until:
                    continue
            filtered.append((str(timestamp or ""), index, item))
        filtered.sort(key=lambda entry: (entry[0], entry[1]))
        total = len(filtered)
        if "cursor" in values:
            offset = _decode_cursor(values["cursor"], fingerprint, total)
        elif offset > total:
            raise ValueError("offset exceeds the available audit records")
        page = filtered[offset:offset + limit]
        next_offset = offset + len(page)
        next_cursor = (_encode_cursor(next_offset, fingerprint)
                       if page and next_offset < total else None)
        return 200, {
            "items": [entry[2] for entry in page],
            "count": len(page),
            "total": total,
            "limit": limit,
            "offset": offset,
            "next_cursor": next_cursor,
            "source": "management-audit",
        }
