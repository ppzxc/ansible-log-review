"""가짜 OpenObserve: ``POST /api/<org>/_search``를 받아 본문·메서드·경로·인증 헤더를 기록하고 정해진 응답을 돌려준다.

플레이북 경계 테스트(tests/integration, molecule)가 쓴다. 응답은 요청 본문(dict)을 받아 ``(상태 코드, JSON)``을 돌려주는 함수다.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Any

Responder = Callable[[dict[str, Any]], tuple[int, dict[str, Any]]]


@dataclass
class Recorded:
    method: str
    path: str
    authorization: str
    body: dict[str, Any]


def ok_hits(hits: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
    return 200, {"hits": hits, "total": len(hits)}


class FakeOpenObserve:
    """with 블록 안에서만 뜬다. ``url``은 ``http://127.0.0.1:<port>``다."""

    def __init__(self, responder: Responder | None = None) -> None:
        self.responder: Responder = responder or (lambda _body: ok_hits([]))
        self.requests: list[Recorded] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else {}
                except ValueError:
                    body = {}
                outer.requests.append(Recorded(self.command, self.path, self.headers.get("Authorization", ""), body))
                status, payload = outer.responder(body)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_GET = do_PUT = do_DELETE = do_PATCH = _handle

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self) -> FakeOpenObserve:
        self._thread.start()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self._server.shutdown()
        self._server.server_close()
