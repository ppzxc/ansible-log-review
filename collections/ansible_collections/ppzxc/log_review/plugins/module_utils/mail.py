"""메일 발송 판단 — 받는 사람·보내는 사람 정리, 설정 해석, 발송 결과 판정. 순수 Python(표준 라이브러리만).

설정은 ``log_review_mail`` 블록(host, port, secure, from, to, 선택 from_name·username·timeout·ehlohost)이다.
SMTP 비밀번호는 환경 변수 ``LOG_REVIEW_SMTP_PASSWORD``로만 받는다(블록에 password가 있으면 문제로 본다).
받는 사람·보내는 사람은 개인정보다: 요약·JSON·로그에 남기지 않고, 주소가 섞일 수 있는 오류 문구는 ``mail_redact``로 가린다.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from email.utils import formataddr
from typing import Any, TypedDict

REDACTED = "<수신자>"
# community.general.mail의 성공 종료 메시지(일부 수신자 거부 시에는 다른 메시지로 끝난다).
SENT_MSG = "Mail sent successfully"
PASSWORD_ENV = "LOG_REVIEW_SMTP_PASSWORD"
SECURE_CHOICES = ("never", "starttls", "always", "try")
DEFAULT_PORT = 587
DEFAULT_SECURE = "starttls"
DEFAULT_TIMEOUT = 30

# 일부러 단순하게: @ 하나, 공백·꺾쇠 없음, 도메인에 점. 배달 가능 여부는 릴레이가 판단한다.
_ADDRESS = re.compile(r'^[^@\s<>,;"]+@[^@\s<>,;"]+\.[^@\s<>,;".]+$')
_SPLIT = re.compile(r"[,;\s]+")
_ADDRESS_LIKE = re.compile(r"[^@\s<>'\",;:()\[\]]+@[^@\s<>'\",;:()\[\]]+")
# 표시 이름은 장식이다: 헤더를 깰 수 있는 문자(CR/LF, 꺾쇠, 따옴표, @)가 있으면 버리고 주소만 보낸다.
# formataddr는 이름마다 RFC 2047 encoded-word 하나를 만든다: 한글 15자까지 75자 안에 든다.
MAX_SENDER_NAME = 64
MAX_SENDER_NAME_ENCODED = 15
_UNSAFE_NAME = re.compile(r'[\x00-\x1f\x7f<>"@]')


class Recipients(TypedDict):
    addresses: list[str]
    invalid: int


class Outcome(TypedDict):
    sent: bool
    error: str


def mail_recipients(value: Any) -> Recipients:
    """받는 사람 설정을 ``{'addresses': [...], 'invalid': n}``로 정리한다.

    목록 또는 쉼표·세미콜론·공백으로 나눈 문자열을 받는다. 대소문자 무시 중복 제거, 순서 유지. 잘못된 값은
    세기만 한다(그래도 누군가의 주소일 수 있으므로 되돌려 보이지 않는다).
    """
    items: list[str] = []
    if isinstance(value, list | tuple):
        for v in value:
            items.extend(_SPLIT.split(str(v or "")))
    elif value is not None:
        items = _SPLIT.split(str(value))
    addresses: list[str] = []
    seen: set[str] = set()
    invalid = 0
    for raw in items:
        item = raw.strip()
        if not item:
            continue
        if not _ADDRESS.match(item):
            invalid += 1
            continue
        if item.lower() in seen:
            continue
        seen.add(item.lower())
        addresses.append(item)
    return {"addresses": addresses, "invalid": invalid}


def mail_sender(address: str, name: str | None = "") -> str:
    """``From`` 값: 이름이 안전하면 ``formataddr``(비ASCII는 RFC 2047), 아니면 주소만."""
    name = str(name or "").strip()
    limit = MAX_SENDER_NAME if name.isascii() else MAX_SENDER_NAME_ENCODED
    if not address or not name or len(name) > limit or _UNSAFE_NAME.search(name):
        return address
    return formataddr((name, address))


def mail_redact(text: Any, addresses: list[str] | None) -> str:
    """주어진 주소·이름과 주소처럼 생긴 모든 토큰을 ``<수신자>``로 바꾼다."""
    out = "" if text is None else str(text)
    for address in sorted({a for a in (addresses or []) if a}, key=len, reverse=True):
        out = re.sub(re.escape(address), REDACTED, out, flags=re.IGNORECASE)
    return _ADDRESS_LIKE.sub(REDACTED, out)


def resolve_mail_settings(block: Any, username_env: str = "", password_set: bool = False) -> dict[str, Any]:
    """``log_review_mail`` 블록을 발송 설정으로 해석한다. 문제는 키 이름과 건수로만 남긴다(주소 값 없음).

    ``username_env``: 환경 변수 LOG_REVIEW_SMTP_USERNAME 값. ``password_set``: LOG_REVIEW_SMTP_PASSWORD가
    비어 있지 않은지. 비밀번호 값 자체는 받지도 돌려주지도 않는다. 로그인은 사용자 이름이 있을 때만 한다.
    """
    problems: list[str] = []
    if not isinstance(block, Mapping):
        block = {}
        problems.append("log_review_mail이 매핑이 아님")
    host = str(block.get("host") or "").strip()
    if not host:
        problems.append("SMTP 서버(host) 없음")
    try:
        port = int(block.get("port", DEFAULT_PORT))
    except (TypeError, ValueError):
        port = 0
    if not 0 < port < 65536:
        problems.append("port가 1~65535 정수가 아님")
    secure = str(block.get("secure") or DEFAULT_SECURE)
    if secure not in SECURE_CHOICES:
        problems.append("secure는 " + "|".join(SECURE_CHOICES) + " 중 하나여야 함")
    try:
        timeout = int(block.get("timeout", DEFAULT_TIMEOUT))
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT
        problems.append("timeout이 정수가 아님")
    if "password" in block:
        problems.append(f"SMTP 비밀번호는 설정 블록에 두지 않는다 — 환경 변수 {PASSWORD_ENV}로만 준다")
    to = mail_recipients(block.get("to"))
    if not to["addresses"]:
        problems.append("받는 사람(to) 없음")
    if to["invalid"]:
        problems.append(f"받는 사람(to) 주소 형식 오류 {to['invalid']}건")
    sender = mail_recipients(block.get("from"))
    if len(sender["addresses"]) != 1 or sender["invalid"]:
        problems.append("보내는 사람(from) 없음 또는 형식 오류 — 주소 1개")
    sender_addr = sender["addresses"][0] if sender["addresses"] else ""
    sender_name = str(block.get("from_name") or "")
    username = str(block.get("username") or username_env or "")
    if username and not password_set:
        problems.append(f"사용자 이름이 있는데 환경 변수 {PASSWORD_ENV}가 비어 있음")
    return {
        "host": host,
        "port": port,
        "secure": secure,
        "timeout": timeout,
        "ehlohost": str(block.get("ehlohost") or ""),
        "to": to["addresses"],
        "sender": sender_addr,
        "sender_name": sender_name,
        "from_header": mail_sender(sender_addr, sender_name),
        "username": username,
        "problems": problems,
    }


def mail_outcome(result: Mapping[str, Any] | None, addresses: list[str] | None) -> Outcome:  # noqa: PLR0911
    """community.general.mail 결과 판정: ``{'sent': bool, 'error': 가린 문구}``.

    수신자 일부 거부는 모듈이 성공으로 끝내도 실패다. 모듈 고유의 성공 메시지만 보낸 것으로 친다.
    """
    result = result or {}
    if result.get("skipped"):
        return {"sent": False, "error": ""}
    if "results" in result:  # 수신자마다 한 번씩 보낸 loop
        judged = [mail_outcome(r, addresses) for r in result.get("results") or []]
        failed = [j for j in judged if not j["sent"]]
        if not judged:
            return {"sent": False, "error": "보낸 메일 없음"}
        if failed:
            return {"sent": False, "error": f"수신자 {len(judged)}명 중 {len(failed)}명 실패 — {failed[0]['error']}"}
        return {"sent": True, "error": ""}
    refused = result.get("result") or {}
    if result.get("failed") or result.get("rc"):
        return {"sent": False, "error": mail_redact(result.get("msg") or "메일 전송 실패", addresses)}
    if refused:
        codes = sorted({str((v or [""])[0]) for v in refused.values()})
        return {"sent": False, "error": f"수신자 {len(refused)}명 거부(SMTP {', '.join(codes)})"}
    if result.get("msg") != SENT_MSG:
        fallback = "메일 모듈 오류(SMTP 접속 실패·시간 초과 등 — 모듈이 성공을 알리지 않음)"
        return {"sent": False, "error": mail_redact(result.get("msg") or fallback, addresses)}
    return {"sent": True, "error": ""}
