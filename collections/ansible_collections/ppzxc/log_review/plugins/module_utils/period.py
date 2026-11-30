"""점검 기간·실행 ID·실행 구분. 시각은 호출자가 주입한다(결정적)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.common import REPORT_TIMEZONE, STAMP, parse_stamp, tz

# 정기(scheduled)는 매월 1일 정기 실행, 수시(on_demand)는 시험용(서명본 등록 불가). 기본은 수시다.
RUN_KINDS = ("on_demand", "scheduled")
DEFAULT_RUN_KIND = "on_demand"
RUN_ID_PREFIX = "lr-"  # Host Audit의 ha-와 구분한다


def _offset(dt: datetime) -> str:
    off = dt.utcoffset()
    total = int(off.total_seconds() // 60) if off else 0
    sign = "+" if total >= 0 else "-"
    return f"{sign}{abs(total) // 60:02d}:{abs(total) % 60:02d}"


def _started(started_at: Any) -> datetime:
    started = parse_stamp(started_at)
    if started is None:
        raise ValueError(f"실행 시작 시각 형식이 맞지 않음(UTC ISO, ...Z): {started_at!r}")
    return started


def run_id(started_at: str) -> str:
    """``lr-<UTC 시작 시각>`` (예: ``lr-20261031T220005Z``)."""
    m = STAMP.match(str(started_at or "").strip())
    if not m:
        raise ValueError(f"실행 시작 시각 형식이 맞지 않음(UTC ISO, ...Z): {started_at!r}")
    return RUN_ID_PREFIX + _started(started_at).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def review_period(started_at: str, tz_name: str | None = REPORT_TIMEZONE) -> dict[str, Any]:
    """점검 기간: 실행 시작 시각이 속한 보고서 시간대 월의 전월 1일 00:00 ~ 말일 24:00(끝은 포함하지 않는다).

    ``start_us``·``end_us``는 OpenObserve ``_search``의 마이크로초, ``utc_offset``은 ``date_format``의 세 번째 인자다.
    """
    zone = tz(tz_name)
    started = _started(started_at).astimezone(zone)
    end = datetime(started.year, started.month, 1, tzinfo=zone)
    prev = end - timedelta(days=1)
    start = datetime(prev.year, prev.month, 1, tzinfo=zone)
    name = tz_name or REPORT_TIMEZONE
    label_tz = "KST" if name == REPORT_TIMEZONE else name
    first, last = start.strftime("%Y-%m-%d 00:00"), prev.strftime("%Y-%m-%d 24:00")
    return {
        "month": start.strftime("%Y-%m"),
        "start": first,
        "end": last,
        "label": f"{first} ~ {last} ({label_tz})",
        "start_us": int(start.timestamp()) * 1000000,
        "end_us": int(end.timestamp()) * 1000000,
        "utc_offset": _offset(start),
        "timezone": name,
        "days": [(start + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(prev.day)],
    }
