"""테스트용 가짜 SMTP 서버(표준 라이브러리만).

127.0.0.1의 빈 포트에서 듣고, 받은 메시지 원문을 ``messages``에, AUTH PLAIN/LOGIN으로 받은 (사용자, 비밀번호)를
``logins``에 남긴다. ``reject``에 넣은 주소는 RCPT에서 550으로 거부한다. STARTTLS는 광고하지 않는다
(테스트는 ``secure: never``로 보낸다).
"""

from __future__ import annotations

import base64
import socketserver
import threading
from collections.abc import Iterator
from contextlib import contextmanager


class _Smtp(socketserver.StreamRequestHandler):
    server: FakeSmtp

    def _say(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode())

    def _auth(self, args: list[str]) -> None:
        mech = args[0].upper() if args else ""
        if mech == "PLAIN":
            blob = args[1] if len(args) > 1 else self._ask("")
            _, user, password = base64.b64decode(blob).decode().split("\0")
        elif mech == "LOGIN":
            user = base64.b64decode(args[1] if len(args) > 1 else self._ask("VXNlcm5hbWU6")).decode()
            password = base64.b64decode(self._ask("UGFzc3dvcmQ6")).decode()
        else:
            self._say("504 unsupported")
            return
        self.server.logins.append((user, password))
        self._say("235 ok")

    def _ask(self, challenge: str) -> str:
        self._say("334 " + challenge)
        return self.rfile.readline().decode().strip()

    def handle(self) -> None:
        self._say("220 fake")
        data: list[bytes] | None = None
        while True:
            line = self.rfile.readline()
            if not line:
                return
            if data is not None:
                if line in (b".\r\n", b".\n"):
                    self.server.messages.append(b"".join(data))
                    data = None
                    self._say("250 ok")
                else:
                    data.append(line[1:] if line.startswith(b"..") else line)
                continue
            words = line.decode(errors="replace").strip().split()
            verb = words[0].upper() if words else ""
            if verb in ("EHLO", "HELO"):
                self._say("250-fake")
                self._say("250 AUTH PLAIN LOGIN")
            elif verb == "AUTH":
                self._auth(words[1:])
            elif verb == "RCPT" and any(r.lower() in line.decode().lower() for r in self.server.reject):
                self._say("550 no such user")
            elif verb == "DATA":
                data = []
                self._say("354 go")
            elif verb == "QUIT":
                self._say("221 bye")
                return
            else:  # MAIL / RCPT / RSET / NOOP
                self._say("250 ok")


class FakeSmtp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, reject: tuple[str, ...] = ()) -> None:
        super().__init__(("127.0.0.1", 0), _Smtp)
        self.messages: list[bytes] = []
        self.logins: list[tuple[str, str]] = []
        self.reject = reject

    @property
    def port(self) -> int:
        return int(self.server_address[1])


@contextmanager
def fake_smtp(reject: tuple[str, ...] = ()) -> Iterator[FakeSmtp]:
    server = FakeSmtp(reject)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
