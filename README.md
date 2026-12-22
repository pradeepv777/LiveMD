# Draftpad (Python / FastAPI + Vanilla JS)

Zero-Node, zero-DB port of Draftpad using **Python + FastAPI + `uvicorn` + native WebSockets** with 100% feature parity (short `/<id>#<key>` links, AES-128-GCM E2EE, Mermaid dark/light themes, PDF print, mobile layout, 500-doc LRU, 30-day TTL, security headers, and `/health`).

## Run locally

```powershell
cd fastapi-app/backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 5000
```

Open http://localhost:5000.

## Run tests

```powershell
python fastapi-app/tests/test_server.py
```

## Deploy on Render

- **Runtime:** Python 3
- **Root Directory:** `fastapi-app/backend`
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
- **Auto-pinger URL:** `https://<your-app>.onrender.com/health`
