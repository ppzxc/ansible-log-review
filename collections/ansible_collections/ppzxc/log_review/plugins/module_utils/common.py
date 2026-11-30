"""Log Review 엔진이 함께 쓰는 작은 헬퍼(원본 host_audit_log_review_common). 표준 라이브러리만 쓴다."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

REPORT_TIMEZONE = "Asia/Seoul"
STAMP = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$")
PII_YES, PII_NO, PII_UNSET = "예", "아니오", "미지정"
NO_DATA = "기록 없음"
GAP_NOTE = "로그가 없는 날이 있어"
FINDING_NOTE = "기준에 걸린 건이 있어"


def to_int(value: Any) -> int:
    """정수로 읽는다. 비었거나 숫자가 아니면 0."""
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def tz(tz_name: str | None) -> tzinfo:
    try:
        return ZoneInfo(tz_name or REPORT_TIMEZONE)
    except Exception:  # 시간대 DB가 없는 러너: 보고서 시간대(KST) 고정 오프셋으로 대신한다
        return timezone(timedelta(hours=9))


def parse_stamp(iso: Any) -> datetime | None:
    """UTC ISO(``...Z``) 문자열을 시각으로. 형식이 맞지 않으면 ``None``."""
    m = STAMP.match(str(iso or "").strip())
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(x) for x in m.groups())
    return datetime(y, mo, d, h, mi, sec, tzinfo=UTC)


def local_iso(iso: Any, tz_name: str | None, fmt: str = "%Y-%m-%d %H:%M") -> str:
    """UTC ISO 문자열을 보고서 시간대 표기로. 형식이 맞지 않으면 받은 문자열 그대로."""
    dt = parse_stamp(iso)
    return dt.astimezone(tz(tz_name)).strftime(fmt) if dt else str(iso or "")


def pii_cell(pii: set[str] | None, host: str) -> str:
    """개인정보처리시스템 표시. ``pii``는 호스트 집합이고 ``None``이면 목록이 없는 것('미지정')."""
    if pii is None:
        return PII_UNSET
    return PII_YES if host in pii else PII_NO


def gap_label(gap: list[str], noun: str = "호스트") -> str:
    """요약 줄의 '로그가 없는 날이 있는 호스트' 표기. 3대까지는 이름을, 그 이상은 대수만 적는다."""
    names = ", ".join(gap) if len(gap) <= 3 else "목록은 3부 1번"
    return f"점검 기간 중 로그가 없는 날이 있는 {noun} {len(gap)}대({names})"
