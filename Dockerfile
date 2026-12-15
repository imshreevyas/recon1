# syntax=docker/dockerfile:1
FROM golang:1.27-bookworm AS tools
ARG SUBFINDER_VERSION=v2.17.0
ARG DNSX_VERSION=v1.3.1
ARG HTTPX_VERSION=v1.13.1
ARG KATANA_VERSION=v1.9.0
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION} \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@${DNSX_VERSION} \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION} \
 && CGO_ENABLED=1 go install github.com/projectdiscovery/katana/cmd/katana@${KATANA_VERSION}

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RECONDECK_DOCKER=1 \
    RECONDECK_PORT=8888 \
    RECONDECK_OPEN_BROWSER=0 \
    HOME=/tmp \
    XDG_CONFIG_HOME=/tmp/.config
WORKDIR /app
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates nmap \
 && mkdir -p /app/recondeck-data /licenses \
 && if [ -f /usr/share/doc/nmap/copyright ]; then cp /usr/share/doc/nmap/copyright /licenses/nmap-copyright; fi \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=tools /go/bin/dnsx /usr/local/bin/dnsx
COPY --from=tools /go/bin/httpx /usr/local/bin/httpx
COPY --from=tools /go/bin/katana /usr/local/bin/katana
COPY licenses/ /licenses/projectdiscovery/
COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir --requirement /app/requirements.txt
COPY app.py /app/app.py
COPY recondeck/ /app/recondeck/
COPY web/ /app/web/
RUN chown -R 10001:10001 /app/recondeck-data
USER 10001:10001
EXPOSE 8888
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8888/api/state', timeout=3).read()" || exit 1
CMD ["python", "app.py"]
