"""Detection and explicit, allow-listed installation for ReconDeck integrations."""
import os
import platform
import signal
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from .config import DOCKER_GUIDES, TOOLS


def os_key() -> str:
    return {"windows": "windows", "darwin": "darwin"}.get(platform.system().lower(), "linux")


def _go_bin(name: str) -> str | None:
    path = shutil.which(name)
    if path:
        return path
    candidates = [Path.home() / "go" / "bin" / (name + (".exe" if os_key() == "windows" else ""))]
    if os_key() == "windows":
        candidates += [Path(os.environ.get("USERPROFILE", "")) / "go" / "bin" / (name + ".exe"),
                       Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Go" / "bin" / (name + ".exe")]
        if name == "nmap":
            candidates += [Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Nmap" / "nmap.exe",
                           Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")) / "Nmap" / "nmap.exe"]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return path


DEFAULT_MAX_OUTPUT_BYTES = 2_000_000
MAX_CONFIGURABLE_OUTPUT_BYTES = 50_000_000


def _configured_output_limit() -> int:
    try:
        value = int(os.environ.get("RECONDECK_MAX_TOOL_OUTPUT_BYTES", str(DEFAULT_MAX_OUTPUT_BYTES)))
    except ValueError:
        return DEFAULT_MAX_OUTPUT_BYTES
    return min(MAX_CONFIGURABLE_OUTPUT_BYTES, max(1024, value))


MAX_OUTPUT_BYTES = _configured_output_limit()
_CANCEL_CONTEXT = threading.local()


class ScanCancelled(Exception):
    """Raised after a scan-owned child process has been stopped cooperatively."""


def bind_scan_cancel_event(event) -> None:
    _CANCEL_CONTEXT.event = event


class BoundedCompletedProcess(subprocess.CompletedProcess):
    def __init__(self, args, returncode, stdout, stderr, output_truncated=False):
        super().__init__(args, returncode, stdout, stderr)
        self.output_truncated = output_truncated


def _create_windows_job(process: subprocess.Popen):
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class BasicLimitInformation(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong), ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD), ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]
    class IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in
                    ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                     "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]
    class ExtendedLimitInformation(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BasicLimitInformation), ("IoInfo", IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateJobObjectW(None, None)
    if not handle:
        return None
    info = ExtendedLimitInformation()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    assigned = kernel32.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info))
    assigned = bool(assigned and kernel32.AssignProcessToJobObject(handle, wintypes.HANDLE(int(process._handle))))
    if not assigned:
        kernel32.CloseHandle(handle)
        return None
    return handle


def _close_windows_job(handle) -> None:
    if os.name == "nt" and handle:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(wintypes.HANDLE(int(handle)))


def _resume_windows_process(process: subprocess.Popen) -> None:
    """Resume a newly created suspended process after assigning its job object."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    class ThreadEntry32(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD), ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG), ("tpDeltaPri", wintypes.LONG), ("dwFlags", wintypes.DWORD)]
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry32)]
    kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry32)]
    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = wintypes.HANDLE
    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000004, 0)
    if snapshot == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "Could not inspect the suspended scan process thread.")
    try:
        entry = ThreadEntry32(); entry.dwSize = ctypes.sizeof(entry)
        found = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while found:
            if entry.th32OwnerProcessID == process.pid:
                thread = kernel32.OpenThread(0x0002, False, entry.th32ThreadID)
                if thread:
                    try:
                        if kernel32.ResumeThread(thread) != 0xFFFFFFFF:
                            return
                    finally:
                        kernel32.CloseHandle(thread)
            found = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    raise OSError(ctypes.get_last_error(), "Could not resume the scan tool process thread.")


def _terminate_process_tree(process: subprocess.Popen, windows_job=None) -> None:
    if os.name == "nt":
        if windows_job:
            try:
                _close_windows_job(windows_job)
            except (OSError, PermissionError):
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try: process.kill()
                except (OSError, PermissionError, ProcessLookupError): pass
            return
        try:
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5, check=False, shell=False)
        except (OSError, PermissionError, subprocess.TimeoutExpired):
            pass
        if process.poll() is None:
            try: process.kill()
            except (OSError, PermissionError, ProcessLookupError): pass
        return
    # Do not reap the group leader before the final signal. On POSIX, the
    # leader PID is also the process-group ID; reaping it can let the OS reuse
    # that ID, so killpg(SIGKILL) could target an unrelated group (EPERM).
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except (PermissionError, OSError):
        # If group signaling is restricted, still stop the direct child. Do not
        # issue a later killpg after this failure because the group ID may not
        # be owned by this process.
        if process.poll() is None:
            try:
                process.kill()
            except (OSError, PermissionError, ProcessLookupError):
                pass
        return
    time.sleep(0.25)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # Some restricted POSIX runners deny a group-wide SIGKILL after
        # SIGTERM. Descendants have already received SIGTERM; still ensure the
        # direct child cannot survive the cleanup.
        if process.poll() is None:
            try:
                process.kill()
            except (OSError, PermissionError, ProcessLookupError):
                pass
    except OSError:
        if process.poll() is None:
            try:
                process.kill()
            except (OSError, PermissionError, ProcessLookupError):
                pass


def _run(args: list[str], timeout: int = 12, input_text: str | None = None,
         max_output_bytes: int | None = None) -> subprocess.CompletedProcess:
    """Run one fixed argument vector with concurrent, bounded pipe capture."""
    limit = MAX_OUTPUT_BYTES if max_output_bytes is None else max(1, min(MAX_CONFIGURABLE_OUTPUT_BYTES, int(max_output_bytes)))
    popen_options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | 0x00000004} if os.name == "nt" else {"start_new_session": True}
    process = subprocess.Popen(args, stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, **popen_options)
    windows_job = _create_windows_job(process)
    if os.name == "nt":
        try:
            _resume_windows_process(process)
        except Exception:
            _terminate_process_tree(process, windows_job)
            raise

    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    lock = threading.Lock()
    output_exceeded = threading.Event()
    readers_done = threading.Event()
    total_bytes = 0
    finished_readers = 0

    def read_stream(name, stream):
        nonlocal total_bytes, finished_readers
        try:
            while True:
                chunk = stream.read1(65536) if hasattr(stream, "read1") else stream.read(65536)
                if not chunk:
                    break
                with lock:
                    remaining = limit - total_bytes
                    if remaining > 0:
                        kept = chunk[:remaining]
                        buffers[name].extend(kept)
                        total_bytes += len(kept)
                    if len(chunk) > remaining:
                        output_exceeded.set()
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass
            with lock:
                finished_readers += 1
                if finished_readers == 2:
                    readers_done.set()

    def write_stdin():
        stream = process.stdin
        if stream is None:
            return
        try:
            payload = input_text.encode("utf-8") if isinstance(input_text, str) else input_text
            if payload:
                stream.write(payload)
                stream.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    readers = [threading.Thread(target=read_stream, args=(name, stream), daemon=True)
               for name, stream in (("stdout", process.stdout), ("stderr", process.stderr))]
    for reader in readers:
        reader.start()
    writer = None
    if input_text is not None:
        writer = threading.Thread(target=write_stdin, daemon=True)
        writer.start()

    deadline = time.monotonic() + timeout
    timed_out = False
    cancelled = False
    cancel_event = getattr(_CANCEL_CONTEXT, "event", None)
    while process.poll() is None or not readers_done.is_set():
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            _terminate_process_tree(process, windows_job)
            windows_job = None
            break
        if output_exceeded.is_set():
            _terminate_process_tree(process, windows_job)
            windows_job = None
            break
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            timed_out = True
            _terminate_process_tree(process, windows_job)
            windows_job = None
            break
        if process.poll() is None:
            try:
                process.wait(timeout=min(0.05, remaining_time))
            except subprocess.TimeoutExpired:
                pass
        else:
            readers_done.wait(min(0.05, remaining_time))

    if process.poll() is None:
        _terminate_process_tree(process, windows_job)
        windows_job = None
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    for reader in readers:
        reader.join(timeout=2)
    if writer:
        writer.join(timeout=1)
    if windows_job:
        _close_windows_job(windows_job)

    with lock:
        stdout = bytes(buffers["stdout"]).decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
        stderr = bytes(buffers["stderr"]).decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
        truncated = output_exceeded.is_set()
    if timed_out:
        exc = subprocess.TimeoutExpired(args, timeout, output=stdout, stderr=stderr)
        exc.output_truncated = truncated
        raise exc
    if cancelled:
        raise ScanCancelled("Scan cancellation stopped the active tool process.")
    return BoundedCompletedProcess(args, process.returncode, stdout, stderr, truncated)


def docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return _run(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=4).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _valid_binary(key: str) -> str | None:
    binary = _go_bin(TOOLS[key]["binary"])
    if not binary:
        return None
    try:
        result = _run([binary, "--version" if key == "nmap" else "-version"], timeout=5)
        output = (result.stdout + result.stderr).lower()
        if key == "httpx" and not ("projectdiscovery" in output or "httpx v" in output or "httpx version" in output):
            return None  # Avoid mistaking the unrelated Python httpx command for this scanner.
        return binary if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _binary_version(key: str, binary: str) -> str:
    try:
        result = _run([binary, "--version" if key == "nmap" else "-version"], timeout=5)
        lines = [line.strip() for line in (result.stdout + result.stderr).splitlines() if line.strip()]
        return lines[0][:180] if lines else "version not reported"
    except (OSError, subprocess.TimeoutExpired):
        return "version check failed"


def _image_present(image: str) -> bool:
    try:
        return _run(["docker", "image", "inspect", image], timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _manual_install() -> dict:
    osname = os_key()
    if osname == "windows":
        return {"go": "winget install --id GoLang.Go --exact", "nmap": "winget install --id Insecure.Nmap --exact"}
    if osname == "darwin":
        return {"go": "brew install go", "nmap": "brew install nmap"}
    if shutil.which("apt-get"):
        return {"go": "sudo apt-get update && sudo apt-get install -y golang-go", "nmap": "sudo apt-get install -y nmap"}
    if shutil.which("dnf"):
        return {"go": "sudo dnf install -y golang", "nmap": "sudo dnf install -y nmap"}
    if shutil.which("pacman"):
        return {"go": "sudo pacman -S --needed go", "nmap": "sudo pacman -S --needed nmap"}
    return {"go": "Install Go from https://go.dev/dl/", "nmap": "Install Nmap from https://nmap.org/download.html"}


def status() -> dict:
    docker = docker_ready()
    commands = _manual_install()
    rows = []
    for key, meta in TOOLS.items():
        binary = _valid_binary(key)
        image = bool(docker and meta["image"] and _image_present(meta["image"]))
        if binary:
            available, runtime, detail = True, "native", _binary_version(key, binary) + " · " + binary
        elif image:
            available, runtime, detail = True, "docker", meta["image"]
        else:
            available, runtime = False, "missing"
            if docker and meta["image"]:
                detail = "docker pull " + meta["image"]
            elif key == "nmap":
                detail = commands["nmap"]
            else:
                detail = commands["go"] + " then go install " + meta["go"]
        rows.append({"id": key, "name": meta["label"], "kind": meta["kind"],
                     "description": meta["description"], "available": available,
                     "runtime": runtime, "detail": detail})
    return {"os": platform.platform(), "docker_cli": bool(shutil.which("docker")),
            "docker_ready": docker, "go": shutil.which("go") or "",
            "items": rows, "docker_guide": DOCKER_GUIDES[os_key()], "install_commands": commands}


def _install_package(key: str, log: list[str], emit=None) -> bool:
    def note(message: str) -> None:
        log.append(message)
        if emit: emit(message)
    commands = _manual_install()
    command_text = commands.get(key)
    if not command_text:
        return False
    osname = os_key()
    if osname == "windows":
        package_id = "GoLang.Go" if key == "go" else "Insecure.Nmap"
        args = ["winget", "install", "--id", package_id, "--exact", "--accept-package-agreements", "--accept-source-agreements"]
    elif osname == "darwin":
        args = ["brew", "install", key]
    elif shutil.which("apt-get"):
        base = ["apt-get", "update"] if key == "update" else ["apt-get", "install", "-y", "golang-go" if key == "go" else "nmap"]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            args = base
        else:
            args = ["sudo", "-n", *base]
    elif shutil.which("dnf"):
        args = ["dnf", "install", "-y", "golang" if key == "go" else "nmap"]
        if not hasattr(os, "geteuid") or os.geteuid() != 0: args = ["sudo", "-n", *args]
    elif shutil.which("pacman"):
        args = ["pacman", "-S", "--needed", "--noconfirm", "go" if key == "go" else "nmap"]
        if not hasattr(os, "geteuid") or os.geteuid() != 0: args = ["sudo", "-n", *args]
    else:
        note("No supported OS package manager detected; manual step: " + command_text)
        return False
    note("Installing " + key + " using the detected OS package manager…")
    try:
        result = _run(args, timeout=900)
        for line in (result.stdout + result.stderr).splitlines()[-25:]: note(line)
        if result.output_truncated:
            note("Output limit exceeded; the package-manager process tree was terminated.")
        if result.returncode != 0:
            note("Install command returned " + str(result.returncode) + ". If it needs interactive admin approval, run manually: " + command_text)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired) as exc:
        note(f"Could not complete {key} installation: {exc}")
        return False


def _ensure_go(log: list[str], note) -> str | None:
    go = shutil.which("go")
    if go: return go
    _install_package("go", log, note)
    if os_key() == "windows":
        candidates = [Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Go" / "bin", Path.home() / "go" / "bin"]
        os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + os.pathsep.join(map(str, candidates))
    go = shutil.which("go")
    if go: return go
    if os_key() == "windows":
        candidate = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Go" / "bin" / "go.exe"
        if candidate.is_file(): return str(candidate)
    return None

def _install_go_tools(keys: list[str], log: list[str], note) -> None:
    pending = [key for key in keys if TOOLS[key].get("go") and not _valid_binary(key)]
    if not pending: return
    go = _ensure_go(log, note)
    if not go:
        note("Go was not available. Manual install command: " + _manual_install().get("go", "Install Go from go.dev/dl/"))
        return
    for key in pending:
        meta = TOOLS[key]
        note("Installing " + meta["label"] + " from its official Go module…")
        try:
            result = _run([go, "install", meta["go"]], timeout=900)
            output = (result.stdout + result.stderr).strip()
            if output: note(output[-3000:])
            if result.output_truncated: note("Output limit exceeded; the Go installer process tree was terminated.")
            if result.returncode != 0: note(meta["label"] + " install failed with exit code " + str(result.returncode))
        except (OSError, subprocess.TimeoutExpired) as exc:
            note(meta["label"] + " install failed: " + str(exc))

def install_recommended(emit=None) -> list[str]:
    """Install the allow-listed toolset after an explicit UI click; never run arbitrary commands."""
    log: list[str] = []
    def note(message: str) -> None:
        log.append(message)
        if emit: emit(message)
    docker = docker_ready()
    keys = list(TOOLS)
    if docker:
        note("Docker is available. Pulling official ProjectDiscovery images; Nmap uses the OS package manager.")
        for key in keys:
            meta = TOOLS[key]
            if not meta["image"]: continue
            if _valid_binary(key):
                note(meta["label"] + ": native executable already available.")
                continue
            if _image_present(meta["image"]):
                note(meta["label"] + ": Docker image already present.")
                continue
            try:
                result = _run(["docker", "pull", meta["image"]], timeout=900)
                note((result.stdout + result.stderr)[-3000:] or meta["label"] + " image pull finished.")
                if result.output_truncated: note("Output limit exceeded; the Docker client process tree was terminated.")
            except (OSError, subprocess.TimeoutExpired) as exc:
                note(meta["label"] + " image pull failed: " + str(exc))
        native_fallback = [key for key in keys if TOOLS[key].get("go") and not _valid_binary(key)
                           and (not TOOLS[key]["image"] or not _image_present(TOOLS[key]["image"]))]
        _install_go_tools(native_fallback, log, note)
        if not _valid_binary("nmap"):
            _install_package("nmap", log, note)
    else:
        note("Docker is not running. Preparing native tools for " + os_key() + ".")
        _install_go_tools(keys, log, note)
        if not _valid_binary("nmap"):
            _install_package("nmap", log, note)
    remaining = [item["name"] for item in status()["items"] if not item["available"]]
    if remaining:
        note("Still unavailable: " + ", ".join(remaining) + ". See setup status for the OS-specific next step.")
    else:
        note("All recommended tools are available.")
    return log


def run_tool(key: str, args: list[str], *, input_text: str = "", timeout: int = 180) -> dict:
    """Run one known tool natively or in its official image; caller supplies validated in-scope input."""
    meta = TOOLS[key]
    binary = _valid_binary(key)
    if binary:
        command = [binary, *args]
        runtime = "native"
    elif meta["image"] and docker_ready() and _image_present(meta["image"]):
        command = ["docker", "run", "--rm", "-i"]
        if key == "subfinder":
            config_home = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "subfinder"
            if os_key() == "windows" and not config_home.exists():
                config_home = Path(os.environ.get("APPDATA", Path.home())) / "subfinder"
            if config_home.is_dir():
                mount = str(config_home.resolve()).replace("\\", "/") + ":/root/.config/subfinder:ro"
                command.extend(["-v", mount])
        command.extend([meta["image"], *args])
        runtime = "docker"
    else:
        return {"status": "not_installed", "runtime": "none", "output": "Tool is not installed or its Docker image is unavailable."}
    try:
        result = _run(command, timeout=timeout, input_text=input_text)
        output = (result.stdout or "")
        error = (result.stderr or "")
        truncated = bool(result.output_truncated)
        return {"status": "truncated" if truncated else "completed" if result.returncode == 0 else "failed",
                "runtime": runtime, "exit_code": result.returncode,
                "output": output[:2_000_000],
                "error": (error[-8000:] + ("\nOutput limit exceeded; the process tree was terminated." if truncated else "")),
                "output_truncated": truncated}
    except subprocess.TimeoutExpired as exc:
        partial_output = exc.output or ""
        if isinstance(partial_output, bytes): partial_output = partial_output.decode(errors="replace")
        partial_error = exc.stderr or ""
        if isinstance(partial_error, bytes): partial_error = partial_error.decode(errors="replace")
        truncated = bool(getattr(exc, "output_truncated", False))
        return {"status": "timeout", "runtime": runtime,
                "output": partial_output[:2_000_000],
                "error": (partial_error[-8000:] + f"\nTimed out after {timeout} seconds." +
                          (" Output limit was also exceeded." if truncated else "")),
                "output_truncated": truncated}
    except OSError as exc:
        return {"status": "failed", "runtime": runtime, "output": "", "error": str(exc)}
