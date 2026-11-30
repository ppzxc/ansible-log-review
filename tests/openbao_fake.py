"""가짜 OpenBao: KV v2 읽기(``GET /v1/<마운트>/data/<문서>``)와 AppRole 로그인만 흉내 낸다. 받은 요청을 ``requests``에 쌓는다.

문서는 ``{"<마운트>/<문서 경로>": 데이터}``로 싣는다. 싣지 않은 문서는 404, ``deny``한 문서는 403이다.
``approle=True``면 로그인으로 받은 토큰이 있어야 읽는다. 기본 문서 트리는 가명이다(RFC 5737, example.com).
"""

from __future__ import annotations

import copy
import json
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Any

ROLE_ID, SECRET_ID, TOKEN = "fake-role", "fake-secret", "approle-issued"

_STORE: dict[str, Any] = {
    "inventory/services/openobserve": {"url": "https://o2.example.com", "org": "acme"},
    "secrets/services/openobserve/readonly": {"username": "reader", "password": "pw"},
    "inventory/config/log_review": {
        "normal_sources": [{"address": "203.0.113.10", "name": "office"}],
        "internal_addresses": [{"address": "192.0.2.0/24", "host": "host-a"}],
        "excluded_sources": [{"address": "198.51.100.5"}],
        "personal_info_systems": ["host-a"],
        "device_admin_accounts": [{"device": "ns0001", "accounts": ["admin"]}],
    },
    "inventory/config/host_audit": {"mail_recipients": ["ops@example.com"]},
}


def default_store() -> dict[str, Any]:
    return copy.deepcopy(_STORE)


@dataclass
class Request:
    method: str
    path: str
    doc: str | None
    token: str | None


class FakeOpenBao:
    """with 블록 안에서만 뜬다. ``url``은 ``http://127.0.0.1:<port>``다."""

    def __init__(self, store: dict[str, Any] | None = None, *, approle: bool = False, deny: Iterable[str] = ()) -> None:
        self.store = default_store() if store is None else store
        self.requests: list[Request] = []
        denied = set(deny)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self, code: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.loads(raw) if raw else {}
                outer.requests.append(Request("POST", self.path, None, None))
                creds = (body.get("role_id"), body.get("secret_id"))
                if self.path == "/v1/auth/approle/login" and creds == (ROLE_ID, SECRET_ID):
                    return self._reply(200, {"auth": {"client_token": TOKEN}})
                return self._reply(400, {"errors": ["invalid role or secret ID"]})

            def do_GET(self) -> None:
                parts = self.path.split("?")[0].split("/")  # ['', 'v1', mount, 'data', *doc]
                doc = f"{parts[2]}/{'/'.join(parts[4:])}" if len(parts) >= 5 and parts[3] == "data" else None
                token = self.headers.get("X-Vault-Token")
                outer.requests.append(Request("GET", self.path, doc, token))
                if (approle and token != TOKEN) or doc in denied:
                    return self._reply(403, {"errors": ["permission denied"]})
                if doc not in outer.store:
                    return self._reply(404, {"errors": []})
                return self._reply(200, {"data": {"data": outer.store[doc]}})

            def log_message(self, format: str, *args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self) -> FakeOpenBao:
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.server.shutdown()
        self.server.server_close()
