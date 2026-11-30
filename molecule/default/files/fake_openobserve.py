"""molecule용 가짜 OpenObserve(표준 라이브러리만). 받은 요청을 한 줄씩 로그 파일에 쓰고 12번을 건드리는 응답을 돌려준다.

python3 fake_openobserve.py <port> <log-file>
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

T0 = 1792026000 * 1000000  # 2026-10-15 10:00:00 KST
HITS = [
    {"user_name": "alice", "source_address": "203.0.113.10", "logins": 1, "first_us": T0, "last_us": T0},
    {
        "user_name": "alice",
        "source_address": "192.0.2.77",
        "logins": 1,
        "first_us": T0 + 30000000,
        "last_us": T0 + 30000000,
    },
]


class Handler(BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        with open(sys.argv[2], "a", encoding="utf-8") as log:
            log.write(f"{self.command} {self.path}\n")
        data = json.dumps({"hits": HITS, "total": len(HITS)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET = do_PUT = do_DELETE = do_PATCH = _handle

    def log_message(self, *_args):
        return


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
