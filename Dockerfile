FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EVIDARA_ENABLE_DOCS=0 PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
WORKDIR /app
# git is a hard runtime dependency of code scans (evidara.code_scan.clone);
# python:*-slim does not ship it. Playwright/Chromium are optional: build
# with --build-arg INSTALL_BROWSER=1 for deep browser checks in the image.
ARG INSTALL_BROWSER=0
COPY pyproject.toml README.md ./
COPY evidara ./evidara
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN --mount=type=secret,id=proxy_ca \
    if [ -f /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi \
 && python -m pip install --no-cache-dir --upgrade "pip>=26.2,<27" \
 && if [ "$INSTALL_BROWSER" = "1" ]; then \
      pip install --no-cache-dir ".[browser]" \
      && python -m playwright install --with-deps chromium \
      && chmod -R a+rX /ms-playwright; \
    else \
      pip install --no-cache-dir .; \
    fi \
 && useradd --create-home --uid 10001 appuser \
 && mkdir -p /app/data \
 && chown -R appuser:appuser /app
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"
CMD ["uvicorn", "evidara.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
