import os
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
_data_dir = os.environ.get("RECONDECK_DATA_DIR", "").strip()
DATA_DIR = Path(_data_dir).expanduser().resolve() if _data_dir else PROJECT_DIR / "recondeck-data"
WEB_DIR = PROJECT_DIR / "web"
# The Docker image opts into an in-container bind; normal runs stay loopback-only.
HOST = "0.0.0.0" if os.environ.get("RECONDECK_DOCKER") == "1" else "127.0.0.1"
try:
    PORT = int(os.environ.get("RECONDECK_PORT", "8765"))
except ValueError as exc:
    raise ValueError("RECONDECK_PORT must be an integer from 1 to 65535.") from exc
if not 1 <= PORT <= 65535:
    raise ValueError("RECONDECK_PORT must be an integer from 1 to 65535.")

TOOLS = {
    "subfinder": {"label": "Subfinder", "binary": "subfinder", "image": "projectdiscovery/subfinder:latest", "go": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "kind": "passive", "description": "Passive subdomain discovery; coverage depends on available public sources and API keys."},
    "dnsx": {"label": "dnsx", "binary": "dnsx", "image": "projectdiscovery/dnsx:latest", "go": "github.com/projectdiscovery/dnsx/cmd/dnsx@latest", "kind": "dns", "description": "A/AAAA/CNAME and DNS response evidence for in-scope hosts."},
    "httpx": {"label": "httpx (ProjectDiscovery)", "binary": "httpx", "image": None, "go": "github.com/projectdiscovery/httpx/cmd/httpx@latest", "kind": "http", "description": "Low-rate HTTP status, title, technology, IP, TLS and server metadata."},
    "katana": {"label": "Katana", "binary": "katana", "image": "projectdiscovery/katana:latest", "go": "github.com/projectdiscovery/katana/cmd/katana@latest", "kind": "crawl", "description": "Scoped, shallow web crawl and JavaScript endpoint clues."},
    "nmap": {"label": "Nmap", "binary": "nmap", "image": None, "kind": "ports", "description": "TCP connect scan of the top 100 ports on the root host only."},
}

DOCKER_GUIDES = {
    "windows": "https://docs.docker.com/desktop/setup/install/windows-install/",
    "darwin": "https://docs.docker.com/desktop/setup/install/mac-install/",
    "linux": "https://docs.docker.com/engine/install/",
}
