FROM python:3.10-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home app && mkdir -p /app/.local /app/db-bootstrap && chown app:app /app /app/.local /app/db-bootstrap
COPY devsec devsec
USER app
EXPOSE 8011
HEALTHCHECK --interval=3s --timeout=3s --start-period=5s --retries=5 CMD python -c "import json, urllib.request; result=json.load(urllib.request.urlopen('http://127.0.0.1:8011/health', timeout=2)); assert result == {'status':'ok','component':'demo-app'}"
CMD ["sh", "-c", "python -m devsec.setup && exec python -m uvicorn devsec.demo:create_demo --factory --host 0.0.0.0 --port 8011 --no-access-log"]
