import sys
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import main  # noqa: E402


class TestFastAPIServer(unittest.TestCase):
    def setUp(self):
        main.documents.clear()
        main.rooms.clear()
        main.ip_connections.clear()
        main.total_connections = 0
        self.client = TestClient(main.app)

    def test_health_and_security_headers(self):
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {"ok": True})
        self.assertEqual(self.client.head("/health").status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res.headers.get("referrer-policy"), "no-referrer")

    def test_clean_short_url_fallback(self):
        res = self.client.get("/k7m2p9x4q1ab")
        self.assertEqual(res.status_code, 200)
        self.assertIn("LiveMD", res.text)
        self.assertNotIn("socket.io", res.text)

    def test_invalid_doc_id_rejected(self):
        with self.client.websocket_connect("/ws") as ws:
            ws.send_json({"type": "get-document", "docId": "../etc/passwd"})
            msg = ws.receive_json()
            self.assertEqual(msg["type"], "db-error")

    def test_sync_save_and_delete_between_two_clients(self):
        with self.client.websocket_connect("/ws") as ws1, self.client.websocket_connect("/ws") as ws2:
            ws1.send_json({"type": "get-document", "docId": "room-1"})
            self.assertEqual(ws1.receive_json(), {"type": "load-document", "content": ""})

            ws2.send_json({"type": "get-document", "docId": "room-1"})
            self.assertEqual(ws2.receive_json(), {"type": "load-document", "content": ""})

            ws1.send_json({"type": "send-changes", "data": "e2ee:v1:abc:def"})
            self.assertEqual(
                ws2.receive_json(),
                {"type": "receive-changes", "data": "e2ee:v1:abc:def"},
            )

            ws1.send_json({"type": "save-document", "id": 1, "data": "e2ee:v1:abc:def"})
            self.assertEqual(ws1.receive_json(), {"type": "save-ack", "id": 1, "ok": True})

            # Oversized payload rejected
            ws1.send_json({"type": "save-document", "id": 2, "data": "x" * (main.MAX_CONTENT_LEN + 1)})
            err = ws1.receive_json()
            self.assertEqual(err["type"], "save-ack")
            self.assertFalse(err["ok"])

            # Delete propagates to collaborator
            ws1.send_json({"type": "delete-document", "id": 3})
            self.assertEqual(ws1.receive_json(), {"type": "delete-ack", "id": 3, "ok": True})
            self.assertEqual(ws2.receive_json(), {"type": "document-deleted"})

    def test_lazy_doc_creation_and_connection_cap(self):
        with self.client.websocket_connect("/ws") as ws:
            ws.send_json({"type": "get-document", "docId": "empty-room"})
            self.assertEqual(ws.receive_json(), {"type": "load-document", "content": ""})
            self.assertNotIn("empty-room", main.documents)

        orig_cap = main.MAX_CONNECTIONS_PER_IP
        main.MAX_CONNECTIONS_PER_IP = 1
        try:
            with self.client.websocket_connect("/ws"):
                with self.assertRaises(Exception):
                    with self.client.websocket_connect("/ws"):
                        pass
        finally:
            main.MAX_CONNECTIONS_PER_IP = orig_cap

    def test_lru_cap_and_ttl_prune(self):
        for i in range(main.MAX_DOCS + 5):
            main.set_document(f"doc-{i}", f"content-{i}")
        self.assertEqual(len(main.documents), main.MAX_DOCS)
        self.assertNotIn("doc-0", main.documents)
        self.assertIn(f"doc-{main.MAX_DOCS + 4}", main.documents)

        main.documents["old-doc"] = ("stale", time.time() - main.TTL_SECONDS - 10)
        main.prune_expired()
        self.assertNotIn("old-doc", main.documents)


if __name__ == "__main__":
    unittest.main()
