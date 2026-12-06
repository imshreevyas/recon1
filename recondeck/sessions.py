"""Helpers for keeping saved scan sessions distinct from scan scope selection."""
from __future__ import annotations


def select_scan_scopes(target: dict, scan_type: str, scope_ids, expired) -> list[dict]:
    """Return validated selected scopes; target scans are pinned to the saved default."""
    scopes = {item.get("id"): item for item in target.get("scopes", [])}
    if scan_type == "target":
        selected_ids = [target.get("default_scope_id")]
    elif scan_type == "scope":
        if not isinstance(scope_ids, list) or not scope_ids or len(scope_ids) > 4:
            raise ValueError("Select between one and four authorized scopes.")
        if len(set(map(str, scope_ids))) != len(scope_ids):
            raise ValueError("A scope can be selected only once per scan.")
        selected_ids = scope_ids
    else:
        raise ValueError("Choose a target scan or an explicit scope scan.")
    if not selected_ids or any(scope_id not in scopes for scope_id in selected_ids):
        raise ValueError("The selected scope no longer exists. Refresh and choose again.")
    selected = [dict(scopes[scope_id]) for scope_id in selected_ids]
    for scope in selected:
        if scope.get("excluded") is True:
            raise ValueError("An excluded scope cannot be selected for a scan.")
        if scope.get("type") in {"root_domain", "wildcard"} and not (
            scope.get("coverage_reviewed") is True
            and scope.get("coverage") == ("wildcard" if scope.get("type") == "wildcard" else "exact")
        ):
            raise ValueError(f"Review exact or wildcard coverage for {scope.get('value', 'this legacy scope')} before scanning.")
        if scope.get("authorization_status") != "confirmed":
            raise ValueError("Every selected scope must be explicitly confirmed as authorized.")
        if expired(scope):
            raise ValueError("A selected authorization scope has expired.")
    return selected


def result_for_scope(session: dict | None, scope_id: str = "") -> dict | None:
    """Pick evidence for a saved scope without changing which session is selected."""
    if not session:
        return None
    if not scope_id or scope_id == "all":
        return session
    scope_results = session.get("scope_results")
    if isinstance(scope_results, list):
        for item in scope_results:
            if not isinstance(item, dict):
                continue
            # ReconDeck's persisted multi-scope format uses `scopes` on each
            # result; accept `scope` and `scope_id` for older/test adapters too.
            candidates = item.get("scopes", [])
            if not isinstance(candidates, list):
                candidates = []
            scope = item.get("scope")
            if isinstance(scope, dict):
                candidates = [*candidates, scope]
            matched = item.get("scope_id") == scope_id
            matched = matched or any(
                isinstance(candidate, dict)
                and (candidate.get("id") == scope_id or candidate.get("value") == scope_id)
                for candidate in candidates
            )
            if matched:
                result = item.get("result", item)
                return result if isinstance(result, dict) else None
        # A multi-scope result is authoritative: do not fall back to the
        # aggregate session for an unknown scope ID.
        return None
    scopes = session.get("scopes", [])
    if any(scope.get("id") == scope_id or scope.get("value") == scope_id for scope in scopes if isinstance(scope, dict)):
        return session
    return None
