FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create an unprivileged non-login user and an isolated 0700 data directory for SQLite & keys
RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data \
    && chown appuser:appuser /app/data \
    && chmod 0700 /app/data

# Install pinned pure-Python dependencies
COPY requirements.txt ./
RUN pip install --only-binary=:all: -r requirements.txt

# Copy application source owned by root (immutable at runtime to appuser)
COPY --chown=root:root VERSION app.py auth_crypto.py db.py ./
COPY --chown=root:root templates ./templates
COPY --chown=root:root static ./static
RUN chmod 0644 /app/VERSION /app/app.py /app/auth_crypto.py /app/db.py /app/requirements.txt \
    && chmod -R a-w,a+rX /app/templates /app/static

USER 10001:10001

VOLUME ["/app/data"]

EXPOSE 4444

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:4444/health', timeout=4)" || exit 1

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "4444", "--no-server-header", "--no-access-log", "--limit-concurrency", "64", "--timeout-graceful-shutdown", "10"]
