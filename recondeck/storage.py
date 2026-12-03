import json
import hashlib
import os
import re
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .config import DATA_DIR
from .scope import normalize_scope


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_state() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / "workspace.json"
    if not path.exists():
        state = _read_legacy_target_files()
    else:
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                raise ValueError("Invalid workspace")
        except (OSError, json.JSONDecodeError, ValueError):
            state = _read_legacy_target_files()
    state.setdefault("targets", [])
    state.setdefault("findings", [])
    state.setdefault("activity", [])
    for target in state["targets"]:
        # Legacy domain records get a compatible, stable scope ID at read time.
        if not target.get("scopes") and target.get("domain"):
            scope = normalize_scope(target["domain"], "root_domain")
            legacy_id = hashlib.sha256((str(target.get("id", "")) + ":legacy-scope").encode()).hexdigest()[:12]
            target["scopes"] = [{"id": legacy_id, **scope,
                "authorization_status": "confirmed", "notes": "Migrated from an existing authorized target.",
                "expires_at": "", "program_ref": "", "created_at": target.get("created_at", timestamp())}]
            target["default_scope_id"] = legacy_id
        target.setdefault("recon_history", [])
    return state


def _read_legacy_target_files() -> dict:
    """Read the original per-target format if workspace.json is absent or damaged."""
    targets, findings = [], []
    if DATA_DIR.exists():
        for folder in DATA_DIR.iterdir():
            if not folder.is_dir() or not re.fullmatch(r"[a-f0-9]{12}", folder.name):
                continue
            try:
                item = json.loads((folder / "target.json").read_text(encoding="utf-8"))
                if item.get("id") == folder.name:
                    targets.append(item)
                records = json.loads((folder / "findings.json").read_text(encoding="utf-8"))
                if isinstance(records, list):
                    findings.extend(records)
            except (OSError, json.JSONDecodeError, AttributeError):
                continue
    return {"targets": targets, "findings": findings, "activity": []}


def save_state(state: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    temp = DATA_DIR / "workspace.tmp"
    temp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, DATA_DIR / "workspace.json")


def record_activity(state: dict, message: str) -> None:
    state["activity"].insert(0, {"text": message, "at": timestamp()})
    state["activity"] = state["activity"][:100]


def create_target(state: dict, name: str, domain: str, *, description: str = "",
                  program_url: str = "", program_ref: str = "", authorization_notes: str = "",
                  scope_type: str = "root_domain", scope_value: str = "",
                  additional_scopes: list[dict] | None = None) -> dict:
    """Create a workspace project without granting authorization to its scope."""
    normalized = normalize_scope(scope_value or domain, scope_type)
    if any(str(item.get("name", "")).strip().casefold() == str(name).strip().casefold()
           for item in state.get("targets", [])):
        raise ValueError("A project with this name already exists.")
    if not str(name).strip():
        raise ValueError("Enter a project name.")
    rows = [{"type": scope_type, "value": scope_value or domain, "excluded": False}, *(additional_scopes or [])]
    scope_records = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Additional scopes must be provided as scope records.")
        item = normalize_scope(row.get("value", ""), row.get("type", ""))
        excluded = row.get("excluded") is True
        key = (item["type"], item["value"], excluded)
        if key in seen:
            raise ValueError(f"Duplicate {'exclusion' if excluded else 'scope'}: {item['value']}.")
        seen.add(key)
        scope_id = uuid.uuid4().hex[:12]
        scope_records.append({"id": scope_id, **item,
            "coverage": "wildcard" if item["type"] == "wildcard" else "exact", "coverage_reviewed": True,
            "excluded": excluded,
            "authorization_status": "excluded" if excluded else "pending",
            "notes": str(row.get("notes", authorization_notes if not excluded else ""))[:2000],
            "expires_at": "", "program_ref": str(row.get("program_ref", program_ref))[:300], "created_at": timestamp()})
    scope_id = scope_records[0]["id"]
    target = {"id": uuid.uuid4().hex[:12], "name": name.strip()[:100],
              "domain": normalized["value"], "description": str(description).strip()[:2000],
              "program_url": str(program_url).strip()[:1000], "program_ref": str(program_ref).strip()[:300],
              "authorization_notes": str(authorization_notes).strip()[:2000],
              "created_at": timestamp(), "recon": None,
              "scopes": scope_records,
              "default_scope_id": scope_id, "recon_history": []}
    folder = DATA_DIR / target["id"]
    folder.mkdir(parents=True, exist_ok=True)
    state["targets"].append(target)
    write_target(target)
    return target


def write_target(target: dict, state: dict | None = None) -> None:
    folder = target_folder(target["id"])
    folder.mkdir(parents=True, exist_ok=True)
    _write_json_atomic(folder / "target.json", target)
    if state is not None:
        records = [item for item in state["findings"] if item["target_id"] == target["id"]]
        _write_json_atomic(folder / "findings.json", records)


def _write_json_atomic(path: Path, value) -> None:
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, path)


def add_finding(state: dict, values: dict) -> dict:
    finding = {key: values.get(key, "") for key in
               ("target_id", "title", "severity", "asset", "details", "remediation")}
    finding.update(id=uuid.uuid4().hex[:12], created_at=timestamp())
    state["findings"].append(finding)
    return finding


def target_folder(target_id: str) -> Path:
    if not re.fullmatch(r"[a-f0-9]{12}", str(target_id)):
        raise ValueError("Invalid target ID.")
    root = DATA_DIR.resolve()
    folder = (root / target_id).resolve()
    if folder.parent != root:
        raise ValueError("Target path is outside the local data directory.")
    return folder


def delete_target(state: dict, target_id: str) -> None:
    folder = target_folder(target_id)
    if folder.exists():
        shutil.rmtree(folder)
    state["targets"] = [t for t in state["targets"] if t["id"] != target_id]
    state["findings"] = [f for f in state["findings"] if f["target_id"] != target_id]


def delete_finding(state: dict, finding_id: str) -> None:
    if not re.fullmatch(r"[a-f0-9]{12}", str(finding_id)):
        raise ValueError("Invalid finding ID.")
    finding = next((f for f in state["findings"] if f["id"] == finding_id), None)
    if not finding:
        raise ValueError("Finding not found.")
    state["findings"].remove(finding)
    target = next((t for t in state["targets"] if t["id"] == finding["target_id"]), None)
    if target:
        write_target(target, state)


def save_scan(target: dict, result: dict, update_current: bool = True) -> dict:
    scan_id = str(result.get("session_id") or uuid.uuid4().hex[:12])
    if not re.fullmatch(r"[a-f0-9]{12}", scan_id):
        raise ValueError("Invalid scan session ID.")
    scans = target_folder(target["id"]) / "scans"
    scans.mkdir(parents=True, exist_ok=True)
    _write_json_atomic(scans / f"{scan_id}.json", result)
    target.setdefault("recon_history", []).append({"id": scan_id, "scanned_at": result.get("scanned_at"),
        "started_at": result.get("started_at"), "completed_at": result.get("completed_at"),
        "scan_type": result.get("scan_type", "scope"), "status": result.get("status"),
        "scopes": result.get("scopes", []), "selected_scope_snapshots": result.get("selected_scope_snapshots", []),
        "modules": result.get("modules", {})})
    if update_current:
        target["recon"] = result
    return target["recon_history"][-1]


def load_scan_session(target: dict, session_id: str) -> dict:
    """Read a saved result without migrating or changing the target history."""
    if not re.fullmatch(r"[a-f0-9]{12}", str(session_id)):
        raise ValueError("Invalid scan session ID.")
    history = next((row for row in target.get("recon_history", [])
                    if isinstance(row, dict) and session_id in {
                        str(row.get("id", "")), str(row.get("session_id", "")), str(row.get("scan_id", ""))
                    }), None)
    if history is None:
        raise FileNotFoundError("Saved scan session was not found in this target's history.")

    target_dir = target_folder(target["id"])
    scans_dir = target_dir / "scans"
    possible_ids = {session_id}
    for key in ("id", "session_id", "scan_id"):
        candidate_id = str(history.get(key, ""))
        if re.fullmatch(r"[a-f0-9]{12}", candidate_id):
            possible_ids.add(candidate_id)
    candidate_paths = [scans_dir / f"{candidate_id}.json" for candidate_id in possible_ids]
    # Older local exports placed per-session JSON alongside target.json.
    candidate_paths.extend(target_dir / f"{candidate_id}.json" for candidate_id in possible_ids)
    for path in candidate_paths:
        if not path.exists():
            continue
        resolved = path.resolve()
        if resolved.parent not in {target_dir.resolve(), scans_dir.resolve()}:
            raise ValueError("Saved session path is outside the target data directory.")
        try:
            result = json.loads(resolved.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("Saved scan evidence file is unreadable or invalid JSON.") from exc
        if not isinstance(result, dict):
            raise ValueError("Saved scan evidence file does not contain a JSON object.")
        return result

    # Legacy target records embedded their latest result in target.json. Older
    # history entries may also carry a result object inline. Return it as-is;
    # never rewrite the target or manufacture a replacement session.
    for key in ("result", "recon", "evidence"):
        embedded = history.get(key)
        if isinstance(embedded, dict):
            return embedded
    embedded = target.get("recon")
    if isinstance(embedded, dict):
        embedded_id = str(embedded.get("session_id", embedded.get("id", "")))
        same_id = embedded_id in possible_ids if embedded_id else False
        same_snapshot = bool(history.get("scanned_at")) and embedded.get("scanned_at") == history.get("scanned_at")
        same_type = not history.get("scan_type") or not embedded.get("scan_type") or embedded.get("scan_type") == history.get("scan_type")
        if (same_id or same_snapshot) and same_type:
            return embedded
    raise FileNotFoundError("Saved scan evidence file is missing for this history entry.")


NOTE_LIMIT = 1_000_000
NOTE_NAME_LIMIT = 100
NOTE_STARTERS = (
    ("overview.md", "# Overview\n\n## Authorization\n\n## Objectives\n\n## Observations\n"),
    ("manual-recon.md", "# Manual recon\n\n"),
    ("endpoints.md", "# Endpoints\n\n"),
)


def _note_folder(target_id: str) -> Path:
    folder = target_folder(target_id) / "notes"
    resolved = folder.resolve()
    if resolved.parent != target_folder(target_id).resolve():
        raise ValueError("Notes path is outside the target data directory.")
    return folder


def _note_id(value: str | None = None) -> str:
    value = value or uuid.uuid4().hex[:12]
    if not re.fullmatch(r"[a-f0-9]{12}", str(value)):
        raise ValueError("Invalid note ID.")
    return str(value)


def _note_name(value: str) -> str:
    name = str(value or "").strip()
    if (not name or len(name) > NOTE_NAME_LIMIT or name in {".", ".."}
            or any(c in name for c in "/\\\0") or any(ord(c) < 32 for c in name)):
        raise ValueError("Use a note name up to 100 characters without path separators.")
    if not name.lower().endswith(".md"):
        name += ".md"
    if len(name) > NOTE_NAME_LIMIT:
        raise ValueError("Note name is too long.")
    return name


def _note_index(folder: Path) -> dict:
    path = folder / "index.json"
    if not path.exists():
        return {"notes": [], "legacy_imports": {}}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("Notes index could not be read; existing files were left untouched.") from exc
    if (not isinstance(value, dict) or not isinstance(value.get("notes", []), list)
            or any(not isinstance(item, dict) for item in value.get("notes", []))
            or not isinstance(value.get("legacy_imports", {}), dict)):
        raise ValueError("Notes index has an unsupported format; existing files were left untouched.")
    value.setdefault("notes", [])
    value.setdefault("legacy_imports", {})
    return value


def _write_note_index(folder: Path, index: dict) -> None:
    _write_json_atomic(folder / "index.json", index)


def _note_file_path(folder: Path, item: dict) -> Path:
    file_name = str(item.get("file") or f"{_note_id(item.get('id'))}.md")
    if file_name != Path(file_name).name or any(c in file_name for c in "/\\\0") or not file_name.lower().endswith(".md"):
        raise ValueError("Notes index contains an unsafe note file reference.")
    path = (folder / file_name).resolve()
    if path.parent != folder.resolve():
        raise ValueError("Note file is outside the target notes directory.")
    return path


def list_notes(target_id: str) -> dict:
    folder = _note_folder(target_id)
    folder.mkdir(parents=True, exist_ok=True)
    index = _note_index(folder)
    known = {item.get("id") for item in index["notes"] if isinstance(item, dict)}
    # Adopt existing Markdown files without replacing or deleting their contents.
    for path in sorted(folder.glob("*.md")):
        if path.is_file() and path.resolve().parent == folder.resolve() and not any(item.get("file") == path.name for item in index["notes"]):
            note_id = uuid.uuid4().hex[:12]
            while note_id in known:
                note_id = uuid.uuid4().hex[:12]
            index["notes"].append({"id": note_id, "name": path.name, "file": path.name,
                                   "created_at": timestamp(), "updated_at": timestamp()})
            known.add(note_id)
    if not index["notes"]:
        for name, content in NOTE_STARTERS:
            note_id = uuid.uuid4().hex[:12]
            _write_text_atomic(folder / f"{note_id}.md", content)
            index["notes"].append({"id": note_id, "name": name, "file": f"{note_id}.md",
                                   "created_at": timestamp(), "updated_at": timestamp()})
    result = []
    for item in index["notes"]:
        note_id = _note_id(item.get("id"))
        path = _note_file_path(folder, item)
        if not path.is_file():
            raise FileNotFoundError(f"Saved note file is missing: {path.name}")
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeError as exc:
            raise ValueError(f"Saved note file is not valid UTF-8: {path.name}") from exc
        result.append({**item, "id": note_id, "name": _note_name(item.get("name", path.name)), "content": content})
    _write_note_index(folder, index)
    return {"notes": result, "legacy_imported": index["legacy_imports"]}


def create_note(target_id: str, name: str, content: str = "") -> dict:
    folder = _note_folder(target_id)
    folder.mkdir(parents=True, exist_ok=True)
    index = _note_index(folder)
    if len(index["notes"]) >= 100:
        raise ValueError("A target can have at most 100 notes.")
    name = _note_name(name)
    if any(str(item.get("name", "")).casefold() == name.casefold() for item in index["notes"]):
        raise ValueError("A note with that name already exists.")
    note_id = uuid.uuid4().hex[:12]
    path = folder / f"{note_id}.md"
    _write_text_atomic(path, _note_content(content))
    item = {"id": note_id, "name": name, "file": path.name, "created_at": timestamp(), "updated_at": timestamp()}
    index["notes"].append(item)
    _write_note_index(folder, index)
    return {**item, "content": _note_content(content)}


def _note_content(value) -> str:
    content = str(value or "")
    if len(content.encode("utf-8")) > NOTE_LIMIT:
        raise ValueError("Note content is larger than 1 MB.")
    return content


def _write_text_atomic(path: Path, value: str) -> None:
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(value, encoding="utf-8")
    os.replace(temp, path)


def _find_note(folder: Path, index: dict, note_id: str) -> tuple[dict, Path]:
    note_id = _note_id(note_id)
    item = next((item for item in index["notes"] if item.get("id") == note_id), None)
    if not item:
        raise ValueError("Note not found.")
    path = _note_file_path(folder, item)
    if not path.is_file():
        raise ValueError("Note file is unavailable.")
    return item, path


def save_note(target_id: str, note_id: str, content: str) -> dict:
    folder = _note_folder(target_id)
    index = _note_index(folder)
    item, path = _find_note(folder, index, note_id)
    _write_text_atomic(path, _note_content(content))
    item["updated_at"] = timestamp()
    _write_note_index(folder, index)
    return {**item, "content": _note_content(content)}


def rename_note(target_id: str, note_id: str, name: str) -> dict:
    folder = _note_folder(target_id)
    index = _note_index(folder)
    item, path = _find_note(folder, index, note_id)
    name = _note_name(name)
    if any(other.get("id") != note_id and str(other.get("name", "")).casefold() == name.casefold() for other in index["notes"]):
        raise ValueError("A note with that name already exists.")
    item.update(name=name, updated_at=timestamp())
    _write_note_index(folder, index)
    return {**item, "content": path.read_text(encoding="utf-8")}


def delete_note(target_id: str, note_id: str) -> None:
    folder = _note_folder(target_id)
    index = _note_index(folder)
    item, path = _find_note(folder, index, note_id)
    path.unlink()
    index["notes"].remove(item)
    _write_note_index(folder, index)


def import_legacy_notes(target_id: str, legacy_notes: list[dict]) -> dict:
    """Idempotently import browser notes; originals remain in localStorage as backup."""
    if not isinstance(legacy_notes, list) or len(legacy_notes) > 100:
        raise ValueError("Invalid legacy notes list.")
    folder = _note_folder(target_id)
    folder.mkdir(parents=True, exist_ok=True)
    index = _note_index(folder)
    mapping = index["legacy_imports"]
    used_names = {str(item.get("name", "")).casefold() for item in index["notes"]}
    for legacy in legacy_notes:
        if not isinstance(legacy, dict) or not isinstance(legacy.get("id"), str):
            raise ValueError("A legacy note is invalid.")
        source_id = legacy["id"][:120]
        if source_id in mapping:
            continue
        name = _note_name(legacy.get("name", "imported-note.md"))
        base = name[:-3]
        suffix = " (imported)"
        candidate = name if name.casefold() not in used_names else f"{base}{suffix}.md"
        number = 2
        while candidate.casefold() in used_names:
            candidate = f"{base}{suffix} {number}.md"
            number += 1
        note = create_note(target_id, candidate, _note_content(legacy.get("content", "")))
        index = _note_index(folder)
        mapping = index["legacy_imports"]
        mapping[source_id] = note["id"]
        used_names.add(candidate.casefold())
        _write_note_index(folder, index)
    return list_notes(target_id)


def delete_scan(target: dict, scan_id: str) -> None:
    if not re.fullmatch(r"[a-f0-9]{12}", str(scan_id)):
        raise ValueError("Invalid scan ID.")
    folder = target_folder(target["id"]) / "scans"
    path = (folder / f"{scan_id}.json").resolve()
    if path.parent != folder.resolve():
        raise ValueError("Scan path is outside the target data directory.")
    if not any(item.get("id") == scan_id for item in target.get("recon_history", [])):
        raise ValueError("Scan record not found.")
    was_current = (target.get("recon") or {}).get("scanned_at") == next((item.get("scanned_at") for item in target["recon_history"] if item.get("id") == scan_id), None)
    path.unlink(missing_ok=True)
    target["recon_history"] = [item for item in target["recon_history"] if item.get("id") != scan_id]
    if was_current:
        previous = target["recon_history"][-1] if target["recon_history"] else None
        previous_file = folder / f"{previous['id']}.json" if previous else None
        try:
            target["recon"] = json.loads(previous_file.read_text(encoding="utf-8")) if previous_file else None
        except (OSError, json.JSONDecodeError):
            target["recon"] = None
