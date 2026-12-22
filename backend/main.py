import asyncio
import json
import re
import time
from collections import OrderedDict, defaultdict
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

DOC_ID_RE = re.compile(r"^[a-z0-9-_]{1,64}$")
MAX_CONTENT_LEN = 200_000
MAX_WS_FRAME_BYTES = 250_000
MAX_DOCS = 500
MAX_TOTAL_CONNECTIONS = 200
MAX_CONNECTIONS_PER_IP = 20
MAX_ROOM_SIZE = 50
TTL_SECONDS = 60 * 60 * 24 * 30
MIN_DB_INTERVAL_SECONDS = 0.2
MIN_CHANGE_INTERVAL_SECONDS = 0.05

PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"

# In-memory store (encrypted ciphertext only); clears on restart/redeploy
documents: "OrderedDict[str, tuple[str, float]]" = OrderedDict()
rooms: "dict[str, set[WebSocket]]" = defaultdict(set)
ip_connections: "dict[str, int]" = defaultdict(int)
total_connections = 0


def is_valid_doc_id(value: object) -> bool:
    return isinstance(value, str) and bool(DOC_ID_RE.match(value))


def prune_expired() -> None:
    cutoff = time.time() - TTL_SECONDS
    expired = [doc_id for doc_id, (_, updated_at) in documents.items() if updated_at < cutoff]
    for doc_id in expired:
        documents.pop(doc_id, None)


def set_document(doc_id: str, content: str) -> None:
    if doc_id not in documents and len(documents) >= MAX_DOCS:
        prune_expired()
        if len(documents) >= MAX_DOCS:
            documents.popitem(last=False)
    documents.pop(doc_id, None)
    documents[doc_id] = (content, time.time())


async def periodic_prune() -> None:
    while True:
        await asyncio.sleep(3600)
        prune_expired()


def is_same_origin(ws: WebSocket) -> bool:
    origin = ws.headers.get("origin")
    if not origin:
        return True
    host = ws.headers.get("host", "")
    return origin.split("://", 1)[-1].rstrip("/") == host


async def broadcast(doc_id: str, message: dict, exclude: WebSocket) -> None:
    targets = list(rooms.get(doc_id, ()))
    for peer in targets:
        if peer is exclude:
            continue
        try:
            await peer.send_json(message)
        except Exception:
            rooms[doc_id].discard(peer)


@asynccontextmanager
async def lifespan(_: FastAPI):
    task = asyncio.create_task(periodic_prune())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.api_route("/health", methods=["GET", "HEAD"])
async def health():
    return JSONResponse({"ok": True})


def client_ip(ws: WebSocket) -> str:
    forwarded = ws.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    return ws.client.host if ws.client else "unknown"


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    global total_connections
    if not is_same_origin(ws):
        await ws.close(code=1008)
        return

    ip = client_ip(ws)
    if total_connections >= MAX_TOTAL_CONNECTIONS or ip_connections[ip] >= MAX_CONNECTIONS_PER_IP:
        await ws.close(code=1013)
        return

    await ws.accept()
    total_connections += 1
    ip_connections[ip] += 1
    active_doc_id: str | None = None
    last_load_at = 0.0
    last_save_at = 0.0
    last_change_at = 0.0
    last_delete_at = 0.0

    try:
        while True:
            raw = await ws.receive_text()
            if len(raw.encode("utf-8")) > MAX_WS_FRAME_BYTES:
                await ws.send_json({"type": "db-error", "message": "Payload too large"})
                continue

            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue

            msg_type = msg.get("type")

            if msg_type == "get-document":
                doc_id = msg.get("docId")
                if not is_valid_doc_id(doc_id):
                    await ws.send_json({"type": "db-error", "message": "Invalid document name"})
                    continue

                now = time.monotonic()
                if now - last_load_at < MIN_DB_INTERVAL_SECONDS:
                    continue
                last_load_at = now

                if active_doc_id and active_doc_id != doc_id:
                    rooms[active_doc_id].discard(ws)
                    if not rooms[active_doc_id]:
                        rooms.pop(active_doc_id, None)

                if ws not in rooms[doc_id] and len(rooms[doc_id]) >= MAX_ROOM_SIZE:
                    await ws.send_json({"type": "db-error", "message": "Document room is full"})
                    continue

                active_doc_id = doc_id
                rooms[doc_id].add(ws)

                content = documents[doc_id][0] if doc_id in documents else ""
                await ws.send_json({"type": "load-document", "content": content})

            elif msg_type == "send-changes":
                # shortcut: full-document last-writer-wins sync; upgrade to Yjs/CRDT for simultaneous multi-cursor edits
                now = time.monotonic()
                if now - last_change_at < MIN_CHANGE_INTERVAL_SECONDS:
                    continue
                last_change_at = now
                data = msg.get("data")
                if not active_doc_id or not isinstance(data, str) or len(data) > MAX_CONTENT_LEN:
                    continue
                await broadcast(active_doc_id, {"type": "receive-changes", "data": data}, exclude=ws)

            elif msg_type == "save-document":
                ack_id = msg.get("id")
                data = msg.get("data")
                if not active_doc_id:
                    await ws.send_json({"type": "save-ack", "id": ack_id, "ok": False, "error": "No active document"})
                    continue
                if not isinstance(data, str) or len(data) > MAX_CONTENT_LEN:
                    await ws.send_json({"type": "save-ack", "id": ack_id, "ok": False, "error": "Document too large (max 200 KB)"})
                    continue

                now = time.monotonic()
                if now - last_save_at < MIN_DB_INTERVAL_SECONDS:
                    await ws.send_json({"type": "save-ack", "id": ack_id, "ok": False, "error": "Saving too fast"})
                    continue
                last_save_at = now

                if data or active_doc_id in documents:
                    set_document(active_doc_id, data)
                await ws.send_json({"type": "save-ack", "id": ack_id, "ok": True})

            elif msg_type == "delete-document":
                # shortcut: delete is unauthenticated (key lives only in #fragment); add a delete token in client+server if hostile guessing matters
                ack_id = msg.get("id")
                if not active_doc_id:
                    await ws.send_json({"type": "delete-ack", "id": ack_id, "ok": False, "error": "No active document"})
                    continue
                now = time.monotonic()
                if now - last_delete_at < MIN_DB_INTERVAL_SECONDS:
                    await ws.send_json({"type": "delete-ack", "id": ack_id, "ok": False, "error": "Too fast"})
                    continue
                last_delete_at = now
                documents.pop(active_doc_id, None)
                await broadcast(active_doc_id, {"type": "document-deleted"}, exclude=ws)
                await ws.send_json({"type": "delete-ack", "id": ack_id, "ok": True})

    except WebSocketDisconnect:
        pass
    finally:
        total_connections = max(0, total_connections - 1)
        ip_connections[ip] -= 1
        if ip_connections[ip] <= 0:
            ip_connections.pop(ip, None)
        if active_doc_id:
            rooms[active_doc_id].discard(ws)
            if not rooms[active_doc_id]:
                rooms.pop(active_doc_id, None)


# Serve static files from public/
app.mount("/", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="static")


@app.exception_handler(404)
async def spa_fallback(request, exc):
    path = request.url.path.lstrip("/")
    if DOC_ID_RE.match(path):
        return FileResponse(PUBLIC_DIR / "index.html")
    return JSONResponse({"detail": "Not found"}, status_code=404)
