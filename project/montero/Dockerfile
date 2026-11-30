# Quillu HelpDesk Copilot -- CMP-5006 capstone (montero). Synthetic lab app.
#
# Build (from project/montero):
#     docker build -t quillu-helpdesk .
# Run (publish on loopback ONLY):
#     docker run --rm -p 127.0.0.1:8080:8000 quillu-helpdesk
#     curl http://127.0.0.1:8080/health
#
# Inside the container the server must listen on 0.0.0.0 to be reachable through
# the port mapping, so HELPDESK_ALLOW_NONLOOPBACK=1 is set HERE and nowhere
# else; the host side stays 127.0.0.1 through "-p 127.0.0.1:...".
#
# The image runs the HARDENED configuration with lab endpoints OFF. Peer images
# must keep HELPDESK_LAB_ENDPOINTS=0 (no outbox/audit/trace routes exist then).
# For local lab measurements run the app directly with python, not this image.
#
# Note: the repo .gitignore may ignore dot-files; commit the ignore file with
#     git add -f project/montero/.dockerignore
#
# Stdlib only: no pip install step, no third-party packages, no ollama.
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
