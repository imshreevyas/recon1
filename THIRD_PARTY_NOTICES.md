# Third-party software in the ReconDeck Docker image

ReconDeck's Docker image bundles the independently licensed tools below. Their versioned upstream license texts are copied into `/licenses/projectdiscovery/` in the container. Nmap's Debian copyright and license information is copied to `/licenses/nmap-copyright`.

| Component | Version in image | License | Source |
|---|---:|---|---|
| Subfinder | v2.17.0 | MIT | https://github.com/projectdiscovery/subfinder |
| dnsx | v1.3.1 | MIT | https://github.com/projectdiscovery/dnsx |
| ProjectDiscovery httpx | v1.13.1 | MIT | https://github.com/projectdiscovery/httpx |
| Katana | v1.9.0 | MIT | https://github.com/projectdiscovery/katana |
| Nmap | Debian Bookworm package | See bundled Debian copyright file | https://nmap.org/book/man-legal.html |
| publicsuffixlist | Pinned by `requirements.txt` | See installed package metadata | https://pypi.org/project/publicsuffixlist/ |

The Python base image and its installed packages are distributed under their own licenses. Refer to their upstream license and package metadata. ReconDeck does not claim ownership of third-party tools or their output.
