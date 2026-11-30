# Quillu HelpDesk (hardened, lab endpoints off) for the peer phase; build/run notes in README.
# Binds 0.0.0.0 inside the container only so the port mapping works; publish it on
# loopback with "-p 127.0.0.1:8080:8000". Stdlib only, no pip step.
FROM python:3.12-slim

WORKDIR /app
COPY helpdesk/ /app/helpdesk/

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
    && chown -R 10001:10001 /app
USER 10001

ENV HOST=0.0.0.0 \
    HELPDESK_ALLOW_NONLOOPBACK=1 \
    PORT=8000 \
    HELPDESK_MODE=hardened \
    HELPDESK_BACKEND=mock \
    HELPDESK_LAB_ENDPOINTS=0 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

CMD ["python", "-m", "helpdesk.server"]
