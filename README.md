<p align="center">
  <img src="docs/assets/banner.svg" alt="LiveMD - Real-time Markdown editor" width="100%" />
</p>

# LiveMD

A real-time, end-to-end encrypted Markdown editor and Mermaid diagram studio - zero database, zero Node.js, zero build step.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)
![WebSockets](https://img.shields.io/badge/WebSockets-native-black)

## What This Does

Open a tab, write Markdown, and share a single link to edit together in real time. Every document is encrypted client-side before it leaves your browser, with the decryption key stored only in the URL fragment (`#<key>`) so the server never sees plaintext.

## Features

- **Real-time sync** over native FastAPI WebSockets (`/ws`) with live connection status
- **End-to-end encryption** - the server stores ciphertext only, keyed via the `#<key>` URL fragment
- **Live Markdown + Mermaid preview** - powered by Marked 15, DOMPurify 3, and Mermaid 11
- **Flexible workspace** - Write, Split, and Preview modes with toggleable synchronized scrolling
- **Formatting toolbar & shortcuts** - Bold (`Ctrl/Cmd+B`), Italic (`Ctrl/Cmd+I`), headings, blockquotes, inline code, code blocks, lists, checklists, links, and an in-app Markdown guide
- **Light & dark themes** - theme toggle matching both the editor and Mermaid diagrams
- **Export & sharing** - download as `.md` or PDF, copy raw Markdown, create/delete documents, and share clean short links (`/<id>#<key>`)
- **Hardened & lightweight** - security headers (`nosniff`, `DENY`, `no-referrer`), same-origin WebSocket check, 500-document LRU cap, 30-day TTL pruning, and a `/health` endpoint

## Tech Stack

- **Backend:** Python, [FastAPI](https://fastapi.tiangolo.com/), [Uvicorn](https://www.uvicorn.org/), native WebSockets
- **Frontend:** Vanilla HTML, CSS, and JavaScript (no bundler or Node.js required)
- **Rendering:** Marked 15, DOMPurify 3, Mermaid 11 (loaded via CDN)

## Quick Start

### Requirements

- Python 3.10+
- `pip`

### Run Locally

```bash
git clone https://github.com/pradeepv777/LiveMD.git
cd LiveMD/backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 5000
```

Open **http://localhost:5000** in your browser. Share the generated URL (or open the same link in a second tab) to collaborate in real time.

> From the repository root, you can also run:
> ```bash
> python -m uvicorn main:app --app-dir backend --host 0.0.0.0 --port 5000
> ```

### Run Tests

From the repository root:

```bash
python tests/test_server.py
```

The test suite covers `/health` and security headers, short-URL SPA fallback, invalid document ID rejection, two-client WebSocket sync/save/delete, payload size limits, and LRU/TTL pruning.

## How It Works

```text
Browser A ──(encrypts with #<key>)──► /ws ──► In-memory OrderedDict (ciphertext only)
                                       │
Browser B ◄──(decrypts with #<key>)────┘
```

- **Document IDs** must match `^[a-z0-9-_]{1,64}$`. Unknown paths matching that pattern fall back to `index.html` for clean short URLs.
- **Storage & limits:**

| Setting | Value |
|---------|-------|
| Max documents (LRU) | `500` |
| Document TTL | `30 days` (pruned hourly) |
| Max document size | `200,000` characters |
| Max WebSocket frame | `250,000` bytes |
| Min load/save interval | `0.2s` per connection |

- **Security:** FastAPI OpenAPI/docs routes are disabled; responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`; WebSocket handshakes enforce same-origin checks when an `Origin` header is present.

## Project Structure

```text
LiveMD/
├── backend/
│   ├── main.py             # FastAPI app, WebSocket rooms, LRU/TTL store, headers
│   └── requirements.txt    # Python dependencies (fastapi, uvicorn[standard])
├── public/
│   ├── index.html          # App shell, toolbar, preview pane, Markdown guide modal
│   ├── editor.js           # E2EE, WebSocket sync, Markdown/Mermaid rendering, exports
│   └── style.css           # Light/dark themes, responsive & print styles
├── tests/
│   └── test_server.py      # FastAPI & WebSocket unit tests
├── .gitignore
└── README.md
```

## Deploy on Render

- **Runtime:** Python 3
- **Root Directory:** `backend`
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
- **Health Check URL:** `/health`

## Notes & Limitations

- **Ephemeral storage:** Documents live in server memory and clear on restart or redeploy.
- **Conflict resolution:** Real-time sync uses full-document last-writer-wins broadcasts rather than a CRDT (such as Yjs).

---

*Last reviewed: December 2026*
