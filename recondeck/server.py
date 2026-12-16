"""Loopback-only HTTP API and static UI server."""
import json
import io
import os
import re
import shutil
import threading
import time
import traceback
import uuid
import webbrowser
import zipfile
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .config import DATA_DIR, HOST, PORT, WEB_DIR
from .program_import import import_program
from .email_posture import normalize_dkim_selectors
from .scanner import prepare_scan, run_scan
from .scope import normalize_scope
from .sessions import select_scan_scopes
from .storage import (add_finding, create_target, delete_finding, delete_scan, delete_target,
                      create_note, delete_note, import_legacy_notes, list_notes, load_scan_session, load_state, record_activity,
                      rename_note, save_note, save_scan, save_state, timestamp, write_target, target_folder)
from .tooling import ScanCancelled, bind_scan_cancel_event, install_recommended, status as tools_status

JOBS: dict[str, dict] = {}
PREPARATIONS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()
STATE_LOCK = threading.Lock()
JOB_CANCEL_EVENTS: dict[str, threading.Event] = {}
SERVER_STARTED_AT = timestamp()


def _event(job_id: str, module: str, status: str, detail: str = "") -> None:
    event = {"at": timestamp(), "module": str(module)[:80], "status": str(status)[:40], "detail": str(detail)[:500]}
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job:
            job.setdefault("events", []).append(event)
            job["events"] = job["events"][-400:]


def _expiry(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 40:
        raise ValueError("Expiry value is too long.")
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Expiry must be a valid ISO date or datetime.") from exc
    return text


def _scope_expired(scope: dict) -> bool:
    expiry = scope.get("expires_at", "")
    if not expiry:
        return False
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", expiry):
        expires_at = datetime.fromisoformat(expiry).replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
    else:
        expires_at = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at < datetime.now(timezone.utc)


def _program_url(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Program URL must be a public HTTP or HTTPS URL without embedded credentials.")
    return text[:1000]


def _invalidate_preparations(target_id: str) -> None:
    with JOBS_LOCK:
        for preparation_id, item in list(PREPARATIONS.items()):
            if item.get("target_id") == target_id:
                PREPARATIONS.pop(preparation_id, None)


def _normalized_exclusions(target: dict | None) -> list[dict]:
    result = []
    for item in (target or {}).get("scopes", []):
        if item.get("excluded") is not True:
            continue
        normalized = normalize_scope(item.get("value", ""), item.get("type", ""))
        result.append({**normalized, "id": item.get("id"), "excluded": True,
            "coverage": "wildcard" if item.get("type") == "wildcard" else "exact", "coverage_reviewed": True})
    return result


def _program_candidate_sets(target: dict | None) -> tuple[list[dict], list[str]]:
    excluded, pending = [], set()
    for imported in (target or {}).get("program_imports", []):
        if not isinstance(imported, dict):
            continue
        for candidate in imported.get("out_of_scope_candidates", []):
            value = str(candidate).strip()
            try:
                kind = "wildcard" if value.startswith("*.") else "hostname"
                excluded.append({**normalize_scope(value, kind), "excluded": True})
            except ValueError:
                continue
        for candidate in imported.get("in_scope_candidates", []):
            try:
                pending.add(normalize_scope(str(candidate).strip(), "hostname")["value"])
            except ValueError:
                continue
    return excluded, sorted(pending)


def _install_worker(job_id: str) -> None:
    def update(line: str) -> None:
        status = "error" if re.search(r"\b(fail(?:ed|ure)?|error|unavailable|could not)\b", line, re.I) else "running"
        _event(job_id, "setup", status, line)
    try:
        with JOBS_LOCK:
            JOBS[job_id]["state"] = "running"
        install_recommended(update)
        ready = all(item["available"] for item in tools_status()["items"])
        with JOBS_LOCK:
            JOBS[job_id]["state"] = "completed" if ready else "partial"
    except Exception as exc:
        traceback.print_exc()
        update(f"Installer stopped: {type(exc).__name__}: {exc}")
        with JOBS_LOCK:
            JOBS[job_id]["state"] = "failed"


def _prepare_worker(job_id: str, target_id: str, scan_type: str, selected: list[dict], exclusions: list[dict],
                    program_exclusions: list[dict], unverified_candidates: list[str], project_reference: dict) -> None:
    try:
        cancel_event = JOB_CANCEL_EVENTS.get(job_id, threading.Event())
        bind_scan_cancel_event(cancel_event)
        with JOBS_LOCK:
            JOBS[job_id]["state"] = "running"
            JOBS[job_id]["operation"] = "Passive candidate discovery"
        plan = prepare_scan(selected, lambda module, status, detail="": _event(job_id, module, status, detail),
                            exclusions, program_exclusions, unverified_candidates)
        if cancel_event.is_set():
            raise ScanCancelled("Preparation cancellation completed.")
        with STATE_LOCK:
            fresh = load_state()
            active_target = next((item for item in fresh["targets"] if item["id"] == target_id), None)
            active_scopes = {item.get("id"): item for item in (active_target or {}).get("scopes", [])}
            current_reference = {key: (active_target or {}).get(key, "") for key in ("program_url", "program_ref", "authorization_notes")}
            current_exclusions = _normalized_exclusions(active_target)
            current_program_exclusions, current_unverified = _program_candidate_sets(active_target)
            if (not active_target or current_reference != project_reference or current_exclusions != exclusions
                    or current_program_exclusions != program_exclusions or current_unverified != unverified_candidates
                    or any(active_scopes.get(scope.get("id")) != scope for scope in selected)):
                raise ValueError("Project scope or authorization changed during preparation. Review and prepare again.")
        if not plan.get("authorized_hosts"):
            plan["blocked_reason"] = "No discovered candidate or exact selected host is authorized. Add and confirm an exact host or wildcard scope before active checks."
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if not job or job.get("cancel_requested") or cancel_event.is_set():
                if job:
                    job.update(state="cancelled", operation="Preparation cancelled", error="Cancelled before host review.")
                JOB_CANCEL_EVENTS.pop(job_id, None)
                return
            PREPARATIONS[job_id] = {"target_id": target_id, "scan_type": scan_type,
                "scopes": [dict(scope) for scope in selected], "exclusions": [dict(item) for item in exclusions],
                "plan": plan, "expires_at": time.time() + 600}
            job.update(state="awaiting_review", operation="Preparation complete", result={
                "preparation_id": job_id, "target_id": target_id, "scan_type": scan_type,
                "scopes": selected, **plan})
        JOB_CANCEL_EVENTS.pop(job_id, None)
    except Exception as exc:
        with JOBS_LOCK:
            if job_id in JOBS:
                cancelled = isinstance(exc, ScanCancelled) or JOB_CANCEL_EVENTS.get(job_id, threading.Event()).is_set()
                JOBS[job_id].update(state="cancelled" if cancelled else "failed", operation="Preparation cancelled" if cancelled else "Preparation failed",
                    error=f"{type(exc).__name__}: {str(exc)[:400]}")
        JOB_CANCEL_EVENTS.pop(job_id, None)


def _scan_worker(job_id: str, target: dict, selected: list[dict], authorization_plan: dict) -> None:
    session_saved = False
    cancel_event = JOB_CANCEL_EVENTS.get(job_id, threading.Event())
    bind_scan_cancel_event(cancel_event)
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        if job.get("cancel_requested"):
            job["state"] = "cancelled"
            JOB_CANCEL_EVENTS.pop(job_id, None)
            return
        job["state"] = "running"
        scan_type = job.get("scan_type", "scope")
        dkim_selectors = job.get("dkim_selectors", [])
        selected_exclusions = job.get("selected_exclusions", [])
        project_reference = job.get("project_reference", {})
        started_at = job.get("started_at", timestamp())
        session_id = job.get("session_id", job_id)
        selected_snapshots = [dict(scope) for scope in selected]
    _event(job_id, "authorization", "confirmed", "Exact active hosts: " + ", ".join(authorization_plan.get("authorized_hosts", [])))
    _event(job_id, "scan", "started", "Selected scopes: " + ", ".join(s["value"] for s in selected))
    try:
        def scan_progress(module, status, detail=""):
            if cancel_event.is_set():
                raise ScanCancelled("Scan cancelled after the active operation stopped.")
            _event(job_id, module, status, detail)
        result = run_scan(target, selected, scan_progress,
                          dkim_selectors=dkim_selectors, authorization_plan=authorization_plan)
        result.update(scan_type=scan_type, session_id=session_id, started_at=started_at,
                      selected_scope_snapshots=selected_snapshots, completed_at=timestamp())
        with STATE_LOCK:
            fresh = load_state()
            saved_target = next((item for item in fresh["targets"] if item["id"] == target["id"]), None)
            active = {scope["id"]: scope for scope in (saved_target or {}).get("scopes", [])}
            current_reference = {key: (saved_target or {}).get(key, "") for key in ("program_url", "program_ref", "authorization_notes")}
            still_authorized = bool(saved_target) and current_reference == project_reference and _normalized_exclusions(saved_target) == selected_exclusions and all(
                scope["id"] in active and active[scope["id"]].get("authorization_status") == "confirmed"
                and active[scope["id"]].get("value") == scope.get("value")
                and active[scope["id"]].get("type") == scope.get("type")
                and active[scope["id"]].get("coverage_reviewed") == scope.get("coverage_reviewed")
                and active[scope["id"]].get("coverage") == scope.get("coverage")
                and not _scope_expired(active[scope["id"]]) for scope in selected)
            if not still_authorized:
                if saved_target:
                    stale_at = timestamp()
                    with JOBS_LOCK:
                        start_events = [dict(event) for event in JOBS.get(job_id, {}).get("events", [])
                                        if event.get("module") == "scan" and event.get("status") == "started"]
                    stale_result = {"session_id": session_id, "scan_type": scan_type, "started_at": started_at,
                                    "completed_at": stale_at, "scanned_at": stale_at, "status": "stale",
                                    "scopes": selected_snapshots, "selected_scope_snapshots": selected_snapshots,
                                    "modules": {}, "events": start_events + [{"at": stale_at, "module": "scan",
                                    "status": "stale", "detail": "Authorization changed during the run; scan evidence was discarded."}]}
                    save_scan(saved_target, stale_result, update_current=False)
                    record_activity(fresh, "Discarded stale scan evidence for " + ", ".join(s["value"] for s in selected))
                    write_target(saved_target, fresh)
                    save_state(fresh)
                with JOBS_LOCK:
                    JOBS[job_id].update(state="stale", error="Target or selected authorization scope changed while scan was running; results were not saved.")
                return
            with JOBS_LOCK:
                persisted_events = [dict(event) for event in JOBS.get(job_id, {}).get("events", [])]
            result["events"] = persisted_events
            result["completed_at"] = timestamp()
            scan_ref = save_scan(saved_target, result)
            session_saved = True
            record_activity(fresh, "Saved " + result["status"] + " scan for " + ", ".join(s["value"] for s in selected))
            write_target(saved_target, fresh)
            save_state(fresh)
        _event(job_id, "storage", "completed", "Scan record " + scan_ref["id"] + " saved locally.")
        with JOBS_LOCK:
            JOBS[job_id].update(state="completed", result={"target_id": target["id"], "scan": scan_ref, "status": result["status"]})
    except Exception as exc:
        cancelled = isinstance(exc, ScanCancelled) or cancel_event.is_set()
        if not cancelled:
            traceback.print_exc()
        _event(job_id, "scan", "cancelled" if cancelled else "error", f"{type(exc).__name__}: {exc}")
        if not session_saved:
            try:
                completed_at = timestamp()
                with JOBS_LOCK:
                    failed_events = [dict(event) for event in JOBS.get(job_id, {}).get("events", [])]
                failed = {"session_id": session_id, "scan_type": scan_type, "started_at": started_at,
                          "completed_at": completed_at, "scanned_at": completed_at, "status": "cancelled" if cancelled else "failed",
                          "scopes": selected_snapshots, "selected_scope_snapshots": selected_snapshots,
                          "modules": {}, "events": failed_events, "error": f"{type(exc).__name__}: {exc}"}
                with STATE_LOCK:
                    fresh = load_state()
                    saved_target = next((item for item in fresh["targets"] if item["id"] == target["id"]), None)
                    active = {scope["id"]: scope for scope in (saved_target or {}).get("scopes", [])}
                    current_reference = {key: (saved_target or {}).get(key, "") for key in ("program_url", "program_ref", "authorization_notes")}
                    still_authorized = bool(saved_target) and current_reference == project_reference and _normalized_exclusions(saved_target) == selected_exclusions and all(
                        scope["id"] in active and active[scope["id"]].get("authorization_status") == "confirmed"
                        and active[scope["id"]].get("value") == scope.get("value")
                        and active[scope["id"]].get("type") == scope.get("type")
                        and not _scope_expired(active[scope["id"]]) for scope in selected_snapshots)
                    if still_authorized:
                        save_scan(saved_target, failed, update_current=False)
                        record_activity(fresh, ("Saved cancelled" if cancelled else "Saved failed") + " scan session for " + ", ".join(s["value"] for s in selected_snapshots))
                        write_target(saved_target, fresh)
                        save_state(fresh)
            except Exception:
                traceback.print_exc()
        with JOBS_LOCK:
            JOBS[job_id].update(state="cancelled" if cancelled else "failed", error=f"{type(exc).__name__}: {exc}")
        JOB_CANCEL_EVENTS.pop(job_id, None)


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def log_message(self, fmt, *args):
        print("[ReconDeck] " + fmt % args)

    def _host_is_local(self) -> bool:
        """Reject DNS-rebinding hostnames before serving API or static content."""
        authority = self.headers.get("Host", "")
        if not authority or authority != authority.strip():
            return False
        try:
            parsed = urlparse("//" + authority)
            if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                return False
            hostname = (parsed.hostname or "").lower()
            return hostname in {"127.0.0.1", "localhost"} and parsed.port == self.server.server_port
        except ValueError:
            return False

    def parse_request(self):
        if not super().parse_request():
            return False
        if not self._host_is_local():
            self.send_error(403, "Invalid Host header for the local ReconDeck service.")
            return False
        return True

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
        super().end_headers()

    def _json(self, value: dict, status: int = 200) -> None:
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _body(self) -> dict:
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = 0
        if size < 0 or size > 2_000_000:
            raise ValueError("Request body is too large.")
        value = json.loads(self.rfile.read(size) or b"{}")
        if not isinstance(value, dict):
            raise ValueError("Expected a JSON object.")
        return value

    def _check_origin(self) -> None:
        origin = self.headers.get("Origin")
        allowed_origins = {
            f"http://127.0.0.1:{self.server.server_port}",
            f"http://localhost:{self.server.server_port}",
        }
        if origin and origin not in allowed_origins:
            raise ValueError("Cross-origin request blocked by the local app.")

    def do_GET(self):
        path = urlparse(self.path)
        if path.path == "/api/workspace/summary":
            with STATE_LOCK:
                state = load_state()
                files = [item for item in DATA_DIR.rglob("*") if item.is_file()]
                note_count = sum(1 for item in files if item.suffix.lower() == ".md" and "notes" in item.parts)
                session_count = sum(len(item.get("recon_history", [])) for item in state["targets"])
                self._json({"projects": len(state["targets"]),
                    "sessions": session_count, "notes": note_count,
                    "findings": len(state["findings"]),
                    "storage_bytes": sum(item.stat().st_size for item in files),
                    "data_dir": str(DATA_DIR.resolve())})
            return
        if path.path == "/api/workspace/backup":
            archive = io.BytesIO()
            root = DATA_DIR.resolve()
            with STATE_LOCK:
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
                    if root.exists():
                        for item in root.rglob("*"):
                            if not item.is_file() or item.name.endswith(".tmp"):
                                continue
                            is_junction = getattr(item, "is_junction", lambda: False)
                            if item.is_symlink() or is_junction():
                                continue
                            resolved = item.resolve()
                            if root not in resolved.parents:
                                raise ValueError("Workspace backup found a path outside the configured data directory.")
                            bundle.write(resolved, resolved.relative_to(root).as_posix())
                        # Add readable note-name aliases alongside their stable ID-based
                        # storage files so a ZIP remains usable without ReconDeck.
                        for target in load_state().get("targets", []):
                            note_folder = (target_folder(target["id"]) / "notes").resolve()
                            if root not in note_folder.parents:
                                raise ValueError("Workspace backup found a note directory outside the configured data directory.")
                            index_path = note_folder / "index.json"
                            if not index_path.is_file():
                                continue
                            try:
                                note_index = json.loads(index_path.read_text(encoding="utf-8"))
                            except (OSError, UnicodeError, json.JSONDecodeError):
                                continue
                            for note in note_index.get("notes", []):
                                stored_name = str(note.get("file", ""))
                                display_name = str(note.get("name", ""))
                                if (not re.fullmatch(r"[a-f0-9]{12}\.md", stored_name)
                                        or not re.fullmatch(r"[^/\\\0]{1,100}\.md", display_name)):
                                    continue
                                note_path = (note_folder / stored_name).resolve()
                                if note_path.parent != note_folder or not note_path.is_file():
                                    continue
                                bundle.write(note_path, f"{target['id']}/notes/{display_name}")
            payload = archive.getvalue()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", 'attachment; filename="recondeck-workspace-backup.zip"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        project_export = re.fullmatch(r"/api/targets/([a-f0-9]{12})/export", path.path)
        if project_export:
            with STATE_LOCK:
                state = load_state()
                target = next((item for item in state["targets"] if item["id"] == project_export.group(1)), None)
                if not target:
                    self._json({"error": "Target not found."}, 404)
                    return
                folder = target_folder(target["id"]).resolve()
                root = DATA_DIR.resolve()
                archive = io.BytesIO()
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
                    if folder.exists():
                        for item in folder.rglob("*"):
                            if not item.is_file() or item.name.endswith(".tmp"):
                                continue
                            resolved = item.resolve()
                            if folder not in resolved.parents or root not in resolved.parents:
                                raise ValueError("Project export found a path outside its local project folder.")
                            bundle.write(resolved, resolved.relative_to(folder).as_posix())
            payload = archive.getvalue()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="recondeck-project-{project_export.group(1)}.zip"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if path.path == "/api/state":
            with STATE_LOCK:
                self._json(load_state())
            return
        if path.path == "/api/setup":
            report = tools_status()
            with JOBS_LOCK:
                report["jobs"] = list(JOBS.values())[-5:]
            self._json(report)
            return
        if path.path == "/api/diagnostics":
            self._json({"project_dir": str(Path(__file__).resolve().parent.parent),
                        "data_dir": str(DATA_DIR.resolve()), "web_dir": str(WEB_DIR.resolve()),
                        "host": HOST, "port": PORT, "pid": os.getpid(),
                        "server_started_at": SERVER_STARTED_AT})
            return
        if path.path in {"/api/setup/job", "/api/scan/job", "/api/scan/prepare/job"}:
            job_id = parse_qs(path.query).get("id", [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                result = json.loads(json.dumps(job)) if job else None
            self._json(result or {"state": "missing", "events": []}, 200 if result else 404)
            return
        if path.path == "/api/scan/active":
            target_id = parse_qs(path.query).get("target_id", [""])[0]
            with JOBS_LOCK:
                job = next((item for item in reversed(list(JOBS.values()))
                    if item.get("target_id") == target_id and item.get("kind") in {"scan", "prepare"}
                    and item.get("state") in {"queued", "running", "cancelling", "awaiting_review"}), None)
                result = json.loads(json.dumps(job)) if job else None
            self._json(result or {"state": "idle"})
            return
        if path.path == "/api/init":
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            self._json({"path": str(DATA_DIR)})
            return
        notes_match = re.fullmatch(r"/api/targets/([a-f0-9]{12})/notes", path.path)
        if notes_match:
            with STATE_LOCK:
                state = load_state()
                if not any(t["id"] == notes_match.group(1) for t in state["targets"]):
                    self._json({"error": "Target not found.", "code": "TARGET_NOT_FOUND"}, 404)
                    return
                try:
                    result = list_notes(notes_match.group(1))
                except FileNotFoundError as exc:
                    self._json({"error": str(exc), "code": "NOTES_FILE_MISSING"}, 404)
                    return
                except (OSError, UnicodeError, ValueError) as exc:
                    self._json({"error": f"Notes are unavailable: {exc}", "code": "NOTES_UNAVAILABLE"}, 500)
                    return
                self._json(result)
            return
        session_match = re.fullmatch(r"/api/targets/([a-f0-9]{12})/sessions/([a-f0-9]{12})", path.path)
        if session_match:
            target_id, session_id = session_match.groups()
            with STATE_LOCK:
                target = next((t for t in load_state()["targets"] if t["id"] == target_id), None)
                history = next((row for row in (target or {}).get("recon_history", [])
                                if isinstance(row, dict) and session_id in {
                                    str(row.get("id", "")), str(row.get("session_id", "")), str(row.get("scan_id", ""))
                                }), None)
                if not target:
                    self._json({"error": "Target not found.", "code": "TARGET_NOT_FOUND"}, 404)
                    return
                if not history:
                    self._json({"error": "Saved scan session not found in this target's history.", "code": "SESSION_NOT_FOUND"}, 404)
                    return
                try:
                    result = load_scan_session(target, session_id)
                except FileNotFoundError as exc:
                    self._json({"error": str(exc), "code": "SESSION_FILE_MISSING"}, 404)
                    return
                except (OSError, UnicodeError, ValueError) as exc:
                    self._json({"error": f"Saved scan evidence could not be read: {exc}", "code": "SESSION_FILE_UNREADABLE"}, 500)
                    return
                self._json(result)
            return
        if path.path.startswith("/api/"):
            self._json({"error": "Not found."}, 404)
            return
        if path.path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self):
        try:
            self._check_origin()
            values = self._body()
            path = urlparse(self.path).path
            if path == "/api/workspace/reset":
                if values.get("confirmation") != "RESET WORKSPACE":
                    raise ValueError("Type RESET WORKSPACE to confirm removal of local workspace data.")
                with JOBS_LOCK:
                    active = [job for job in JOBS.values() if job.get("kind") in {"scan", "prepare"} and job.get("state") in {"queued", "running", "cancelling"}]
                if active:
                    raise ValueError("Workspace reset is unavailable while a scan is queued or running.")
                with STATE_LOCK:
                    state = load_state()
                    root = DATA_DIR.resolve()
                    for target in state.get("targets", []):
                        folder_path = target_folder(target["id"])
                        is_junction = getattr(folder_path, "is_junction", lambda: False)
                        if folder_path.is_symlink() or is_junction():
                            raise ValueError("Reset found a symlink or junction in the workspace; no data was removed.")
                        folder = folder_path.resolve()
                        if folder.parent != root:
                            raise ValueError("Reset path validation failed; no workspace data was removed.")
                    for target in state.get("targets", []):
                        folder_path = target_folder(target["id"])
                        is_junction = getattr(folder_path, "is_junction", lambda: False)
                        if folder_path.is_symlink() or is_junction():
                            raise ValueError("Reset found a symlink or junction in the workspace; no data was removed.")
                        folder = folder_path.resolve()
                        if folder.parent != root:
                            raise ValueError("Reset path validation failed; no workspace data was removed.")
                        if folder.exists(): shutil.rmtree(folder)
                    index = (root / "workspace.json").resolve()
                    if index.parent != root:
                        raise ValueError("Workspace index path validation failed.")
                    if index.exists(): index.unlink()
                    save_state({"targets": [], "findings": [], "activity": []})
                    with JOBS_LOCK:
                        PREPARATIONS.clear()
                        for job in JOBS.values():
                            if job.get("kind") == "prepare" and job.get("state") == "awaiting_review":
                                job.update(state="cancelled", operation="Workspace reset before review", error="Workspace data was reset.")
                self._json({"ok": True})
                return
            if path == "/api/program-import":
                if not values.get("url"):
                    raise ValueError("Enter a public bug bounty program URL.")
                imported = import_program(str(values["url"]))
                self._json({"program": imported})
                return
            if path == "/api/setup/install":
                if not values.get("confirm_install"):
                    raise ValueError("Confirm that you want to install the listed tools.")
                job_id = uuid.uuid4().hex[:12]
                job = {"id": job_id, "state": "queued", "events": [], "created_at": timestamp()}
                with JOBS_LOCK:
                    if any(j.get("kind") == "setup" and j.get("state") in {"queued", "running"} for j in JOBS.values()):
                        raise ValueError("Tool setup is already running.")
                    job["kind"] = "setup"
                    JOBS[job_id] = job
                threading.Thread(target=_install_worker, args=(job_id,), daemon=True).start()
                self._json(job, 202)
                return
            if path == "/api/scan/cancel":
                job_id = str(values.get("id", ""))
                with JOBS_LOCK:
                    job = JOBS.get(job_id)
                    if not job or job.get("kind") not in {"scan", "prepare"}:
                        raise ValueError("No cancellable scan operation was found.")
                    if job.get("state") == "awaiting_review":
                        PREPARATIONS.pop(job_id, None)
                        job.update(state="cancelled", operation="Prepared host list discarded", error="Cancelled before active checks started.")
                        JOB_CANCEL_EVENTS.pop(job_id, None)
                    elif job.get("state") in {"queued", "running", "cancelling"}:
                        event = JOB_CANCEL_EVENTS.get(job_id)
                        if event is None:
                            event = threading.Event(); JOB_CANCEL_EVENTS[job_id] = event
                        event.set()
                        job.update(state="cancelling", operation="Cancellation requested; waiting for owned work to stop.")
                    elif job.get("state") in {"cancelled", "failed", "completed", "stale"}:
                        self._json({"id": job_id, "state": job["state"], "operation": job.get("operation", "Operation has already stopped.")})
                        return
                    response = {"id": job_id, "state": job["state"], "operation": job.get("operation", "")}
                self._json(response, 202 if response["state"] == "cancelling" else 200)
                return
            if path == "/api/scan/prepare":
                if not values.get("authorized"):
                    raise ValueError("Confirm authorization before preparing candidate checks.")
                target_id = str(values.get("target_id", ""))
                scan_type = str(values.get("scan_type", "scope"))
                scope_ids = values.get("scope_ids") or []
                with STATE_LOCK:
                    state = load_state()
                    target = next((item for item in state["targets"] if item["id"] == target_id), None)
                    if not target:
                        raise ValueError("Target not found.")
                    selected = select_scan_scopes(target, scan_type, scope_ids, _scope_expired)
                    for scope in selected:
                        normalized = normalize_scope(scope["value"], scope["type"])
                        if normalized["value"] != scope["value"]:
                            raise ValueError("A saved scope is not normalized. Review it before scanning.")
                exclusions = _normalized_exclusions(target)
                program_exclusions, unverified_candidates = _program_candidate_sets(target)
                prep_id = uuid.uuid4().hex[:12]
                with JOBS_LOCK:
                    now = time.time()
                    for old_id in [key for key, item in PREPARATIONS.items() if item.get("expires_at", 0) < now]:
                        PREPARATIONS.pop(old_id, None)
                    if any(j.get("kind") in {"prepare", "scan"} and j.get("target_id") == target_id and j.get("state") in {"queued", "running", "cancelling"} for j in JOBS.values()):
                        raise ValueError("A scan or scan preparation is already running for this target.")
                    JOBS[prep_id] = {"id": prep_id, "kind": "prepare", "target_id": target_id, "scan_type": scan_type,
                        "state": "queued", "operation": "Queued for passive discovery", "events": [], "created_at": timestamp()}
                    JOB_CANCEL_EVENTS[prep_id] = threading.Event()
                project_reference = {key: target.get(key, "") for key in ("program_url", "program_ref", "authorization_notes")}
                threading.Thread(target=_prepare_worker, args=(prep_id, target_id, scan_type, selected, exclusions,
                    program_exclusions, unverified_candidates, project_reference), daemon=True).start()
                self._json({"id": prep_id, "preparation_id": prep_id, "state": "queued", "operation": "Queued for passive discovery"}, 202)
                return
            if path == "/api/scan":
                if not values.get("authorized"):
                    raise ValueError("Confirm authorization before scanning.")
                target_id = str(values.get("target_id", ""))
                scan_type = str(values.get("scan_type", "scope"))
                scope_ids = values.get("scope_ids") or []
                preparation_id = str(values.get("preparation_id", ""))
                dkim_selectors = normalize_dkim_selectors(values.get("dkim_selectors", []))
                with STATE_LOCK:
                    state = load_state()
                    target = next((item for item in state["targets"] if item["id"] == target_id), None)
                    if not target:
                        raise ValueError("Target not found.")
                    selected = select_scan_scopes(target, scan_type, scope_ids, _scope_expired)
                    for scope in selected:
                        checked = normalize_scope(scope["value"], scope["type"])
                        if checked["value"] != scope["value"]:
                            raise ValueError("A saved scope is not normalized. Review it before scanning.")
                    if not values.get("confirm_active_hosts"):
                        raise ValueError("Review and confirm the exact authorized host list before active checks.")
                    with JOBS_LOCK:
                        preparation = PREPARATIONS.pop(preparation_id, None)
                    if not preparation or preparation.get("expires_at", 0) < time.time():
                        raise ValueError("The scan preparation expired. Prepare and review the authorized hosts again.")
                    current_exclusions = _normalized_exclusions(target)
                    if (preparation.get("target_id") != target_id or preparation.get("scan_type") != scan_type
                            or preparation.get("scopes") != selected or preparation.get("exclusions", []) != current_exclusions):
                        raise ValueError("Target or scope selection changed. Prepare the scan again.")
                    plan = preparation["plan"]
                    if not plan.get("authorized_hosts"):
                        raise ValueError(plan.get("blocked_reason") or "No authorized hosts are available for active checks.")
                    if values.get("active_hosts") != plan.get("authorized_hosts"):
                        raise ValueError("The authorized host list changed. Prepare the scan again.")
                    busy = next((j for j in JOBS.values() if j.get("kind") in {"scan", "prepare"} and j.get("target_id") == target_id and j.get("state") in {"queued", "running", "cancelling"}), None)
                    if busy:
                        raise ValueError("A scan is already running for this target.")
                    job_id = uuid.uuid4().hex[:12]
                    started_at = timestamp()
                    job = {"id": job_id, "session_id": job_id, "kind": "scan", "scan_type": scan_type,
                           "target_id": target_id, "selected_scope_snapshots": selected,
                           "selected_exclusions": current_exclusions,
                           "project_reference": {key: target.get(key, "") for key in ("program_url", "program_ref", "authorization_notes")},
                           "dkim_selectors": dkim_selectors, "authorization_plan": plan,
                           "started_at": started_at, "state": "queued", "events": [], "created_at": started_at}
                    record_activity(state, f"Started {scan_type} scan for " + ", ".join(s["value"] for s in selected))
                    save_state(state)
                    with JOBS_LOCK:
                        JOBS[job_id] = job
                        JOB_CANCEL_EVENTS[job_id] = threading.Event()
                threading.Thread(target=_scan_worker, args=(job_id, target, selected, plan), daemon=True).start()
                self._json(job, 202)
                return
            with STATE_LOCK:
                state = load_state()
                if path == "/api/targets":
                    scope_type = str(values.get("scope_type", "root_domain"))
                    scope_value = str(values.get("scope_value", values.get("domain", "")))
                    scope = normalize_scope(scope_value, scope_type)
                    target = create_target(state, str(values.get("name", "")), scope["value"],
                        description=values.get("description", ""), program_url=_program_url(values.get("program_url", "")),
                        program_ref=values.get("program_ref", ""), authorization_notes=values.get("authorization_notes", ""),
                        scope_type=scope_type, scope_value=scope_value,
                        additional_scopes=values.get("additional_scopes", []))
                    record_activity(state, "Created project " + target["name"] + " with an unconfirmed scope")
                    save_state(state)
                    self._json({"target": target})
                    return
                match = re.fullmatch(r"/api/targets/([a-f0-9]{12})/edit", path)
                if match:
                    target = next((item for item in state["targets"] if item["id"] == match.group(1)), None)
                    if not target:
                        raise ValueError("Target not found.")
                    name = str(values.get("name", "")).strip()
                    if not name:
                        raise ValueError("Enter a project name.")
                    if any(item["id"] != target["id"] and item.get("name", "").strip().casefold() == name.casefold()
                           for item in state["targets"]):
                        raise ValueError("Another project already uses this name.")
                    target.update(name=name[:100], description=str(values.get("description", target.get("description", ""))).strip()[:2000],
                                  program_url=_program_url(values.get("program_url", target.get("program_url", ""))),
                                  program_ref=str(values.get("program_ref", target.get("program_ref", ""))).strip()[:300],
                                  authorization_notes=str(values.get("authorization_notes", target.get("authorization_notes", ""))).strip()[:2000])
                    _invalidate_preparations(target["id"])
                    record_activity(state, "Updated project settings for " + target["name"])
                    write_target(target, state)
                    save_state(state)
                    self._json({"target": target})
                    return
                note_match = re.fullmatch(r"/api/targets/([a-f0-9]{12})/notes(?:/([a-f0-9]{12})/(save|rename|delete))?", path)
                if note_match or re.fullmatch(r"/api/targets/([a-f0-9]{12})/notes/import", path):
                    if path.endswith("/import"):
                        target_id = re.fullmatch(r"/api/targets/([a-f0-9]{12})/notes/import", path).group(1)
                        if not any(t["id"] == target_id for t in state["targets"]):
                            raise ValueError("Target not found.")
                        result = import_legacy_notes(target_id, values.get("notes"))
                        self._json(result)
                        return
                    target_id, note_id, action = note_match.groups()
                    if not any(t["id"] == target_id for t in state["targets"]):
                        raise ValueError("Target not found.")
                    if not note_id:
                        result = create_note(target_id, values.get("name", "new-note.md"), values.get("content", ""))
                    elif action == "save":
                        result = save_note(target_id, note_id, values.get("content", ""))
                    elif action == "rename":
                        result = rename_note(target_id, note_id, values.get("name", ""))
                    else:
                        if not values.get("confirm"):
                            raise ValueError("Confirm note deletion.")
                        delete_note(target_id, note_id)
                        self._json({"ok": True})
                        return
                    self._json({"note": result})
                    return
                match = re.fullmatch(r"/api/targets/([a-f0-9]{12})/scopes", path)
                if match:
                    target = next((item for item in state["targets"] if item["id"] == match.group(1)), None)
                    if not target:
                        raise ValueError("Target not found.")
                    normalized = normalize_scope(values.get("value", ""), values.get("type", ""))
                    excluded = values.get("excluded") is True
                    duplicate = next((s for s in target.get("scopes", []) if s["type"] == normalized["type"] and s["value"] == normalized["value"] and (s.get("excluded") is True) == excluded), None)
                    if duplicate:
                        raise ValueError("This scope already exists on the target.")
                    scope = {"id": uuid.uuid4().hex[:12], **normalized, "excluded": excluded,
                        "coverage": "wildcard" if normalized["type"] == "wildcard" else "exact",
                        "coverage_reviewed": True,
                        "authorization_status": "excluded" if excluded else ("confirmed" if values.get("authorized") is True else "pending"),
                        "notes": str(values.get("notes", ""))[:2000], "expires_at": _expiry(values.get("expires_at", "")),
                        "program_ref": str(values.get("program_ref", ""))[:300], "created_at": timestamp()}
                    target.setdefault("scopes", []).append(scope)
                    record_activity(state, "Added " + scope["type"] + " scope " + scope["value"])
                    write_target(target, state)
                    save_state(state)
                    self._json({"target": target, "scope": scope})
                    return
                match = re.fullmatch(r"/api/scopes/([a-f0-9]{12})/(edit|confirm|delete|review)", path)
                if match:
                    scope_id, action = match.groups()
                    target = next((item for item in state["targets"] if any(s["id"] == scope_id for s in item.get("scopes", []))), None)
                    if not target:
                        raise ValueError("Scope not found.")
                    scope = next(s for s in target["scopes"] if s["id"] == scope_id)
                    if action == "delete":
                        if not values.get("confirm"):
                            raise ValueError("Confirm scope deletion.")
                        target["scopes"] = [s for s in target["scopes"] if s["id"] != scope_id]
                        if target.get("default_scope_id") == scope_id:
                            target["default_scope_id"] = target["scopes"][0]["id"] if target["scopes"] else ""
                    elif action == "confirm":
                        if scope.get("type") in {"root_domain", "wildcard"} and not scope.get("coverage_reviewed"):
                            raise ValueError("Review exact or wildcard coverage before confirming this legacy scope.")
                        if not values.get("authorized"):
                            raise ValueError("Explicitly confirm that this scope is authorized and program eligibility has been reviewed.")
                        scope["authorization_status"] = "confirmed"
                    elif action == "review":
                        if scope.get("type") != "root_domain" or scope.get("coverage_reviewed"):
                            raise ValueError("Only an ambiguous legacy root-domain scope needs coverage review.")
                        if not values.get("authorized"):
                            raise ValueError("Explicitly confirm authorization for the reviewed scope boundary.")
                        coverage = values.get("coverage")
                        if coverage == "exact":
                            normalized = normalize_scope(scope.get("value", ""), "root_domain")
                        elif coverage == "wildcard":
                            normalized = normalize_scope("*." + scope.get("value", ""), "wildcard")
                        else:
                            raise ValueError("Choose exact-domain or wildcard-subdomain coverage.")
                        scope.update(normalized, coverage=coverage, coverage_reviewed=True,
                                     authorization_status="confirmed")
                    else:
                        normalized = normalize_scope(values.get("value", scope["value"]), values.get("type", scope["type"]))
                        changed_boundary = normalized["type"] != scope["type"] or normalized["value"] != scope["value"]
                        reviewed = True if changed_boundary else scope.get("coverage_reviewed", normalized["type"] not in {"root_domain", "wildcard"})
                        scope.update(normalized,
                                     coverage="wildcard" if normalized["type"] == "wildcard" else "exact",
                                     coverage_reviewed=reviewed,
                                     notes=str(values.get("notes", scope.get("notes", "")))[:2000],
                                     expires_at=_expiry(values.get("expires_at", scope.get("expires_at", ""))),
                                     program_ref=str(values.get("program_ref", scope.get("program_ref", "")))[:300])
                        if changed_boundary:
                            scope["authorization_status"] = "confirmed" if values.get("authorized") is True else "pending"
                    write_target(target, state)
                    save_state(state)
                    self._json({"target": target})
                    return
                match = re.fullmatch(r"/api/targets/([a-f0-9]{12})/default-scope", path)
                if match:
                    target = next((item for item in state["targets"] if item["id"] == match.group(1)), None)
                    scope_id = str(values.get("scope_id", ""))
                    default_scope = next((s for s in target.get("scopes", []) if s["id"] == scope_id), None) if target else None
                    if not target or not default_scope or default_scope.get("excluded") is True:
                        raise ValueError("Choose a scope saved on this target.")
                    target["default_scope_id"] = scope_id
                    write_target(target, state)
                    save_state(state)
                    self._json({"target": target})
                    return
                match = re.fullmatch(r"/api/targets/([a-f0-9]{12})/program-import", path)
                if match:
                    target = next((item for item in state["targets"] if item["id"] == match.group(1)), None)
                    if not target or not values.get("program"):
                        raise ValueError("Target and extracted program record are required.")
                    target.setdefault("program_imports", []).append(values["program"])
                    target["program_url"] = _program_url(values["program"].get("program_url", target.get("program_url", "")))
                    if values["program"].get("program_name"):
                        target["program_ref"] = str(values["program"]["program_name"]).strip()[:300]
                    _invalidate_preparations(target["id"])
                    write_target(target, state)
                    save_state(state)
                    self._json({"target": target})
                    return
                if path == "/api/findings":
                    target = next((item for item in state["targets"] if item["id"] == values.get("target_id")), None)
                    if not target:
                        raise ValueError("Select a valid target.")
                    finding = add_finding(state, values)
                    record_activity(state, "Recorded finding: " + finding["title"][:80])
                    write_target(target, state)
                    save_state(state)
                    self._json({"finding": finding})
                    return
                match = re.fullmatch(r"/api/delete/(target|finding|scan)", path)
                if match:
                    kind = match.group(1)
                    if not values.get("confirm"):
                        raise ValueError("Confirm this deletion.")
                    if kind == "target":
                        delete_target(state, str(values.get("target_id", "")))
                        record_activity(state, "Deleted target and its local data folder")
                    elif kind == "finding":
                        delete_finding(state, str(values.get("finding_id", "")))
                        record_activity(state, "Deleted local finding record")
                    else:
                        target = next((item for item in state["targets"] if item["id"] == values.get("target_id")), None)
                        if not target:
                            raise ValueError("Target not found.")
                        delete_scan(target, str(values.get("scan_id", "")))
                        write_target(target, state)
                        record_activity(state, "Deleted local scan record")
                    save_state(state)
                    self._json({"ok": True, "state": state})
                    return
            self._json({"error": "Not found."}, 404)
        except Exception as exc:
            traceback.print_exc()
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 400)


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    print(f"ReconDeck {__import__('recondeck').__version__} at http://127.0.0.1:{PORT}")
    print(f"Workspace: {DATA_DIR}")
    if os.environ.get("RECONDECK_DOCKER") == "1":
        print("Bound inside the Docker container. Keep the published host port loopback-only.")
    else:
        print("Bound to loopback only. Use only targets you are authorized to assess. Stop with Ctrl+C.")
    if os.environ.get("RECONDECK_OPEN_BROWSER", "1").lower() not in {"0", "false", "no"}:
        try:
            webbrowser.open(f"http://{HOST}:{PORT}")
        except Exception:
            pass
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
