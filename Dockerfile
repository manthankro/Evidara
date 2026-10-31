FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY kavachscan ./kavachscan
RUN --mount=type=secret,id=proxy_ca \
    if [ -f /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi \
 && python -m pip install --no-cache-dir --upgrade "pip>=26.2,<27" \
 && pip install --no-cache-dir . \
 && useradd --create-home --uid 10001 appuser \
 && mkdir -p /app/data \
 && chown -R appuser:appuser /app
USER appuser
EXPOSE 8000
CMD ["uvicorn", "kavachscan.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
