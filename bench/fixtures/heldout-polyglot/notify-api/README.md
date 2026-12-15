# notify-api

FastAPI service that stores notifications and renders message templates.

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
pytest
```

All endpoints require the shared `X-Internal-Token` header (set by the gateway)
and a `X-Tenant-ID`. Templates live in `NOTIFY_TEMPLATE_DIR`.
