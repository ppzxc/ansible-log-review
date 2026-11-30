"""1부 서버(accounts)·장비(devices) 판정이 함께 쓰는 시각·업무시간·수집 공백 헬퍼."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date, datetime, timedelta
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils import collection
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import AUTO, PARTIAL

# 보고서 표에 싣는 행 수 한도(A4 인쇄). 넘으면 요약에 남은 수를 적는다.
MAX_ROWS = 200
MINUTE = "date_format(_timestamp, '%Y-%m-%d %H:%M', '{offset}')"
HOUR = "date_format(_timestamp, '%Y-%m-%d %H', '{offset}')"


def text(value: Any) -> str:
    return str(value if value is not None else "").strip()


def cap_rows(rows: list[Any], parts: list[str]) -> list[Any]:
    """표 행을 ``MAX_ROWS``로 자르고, 잘렸으면 요약 조각(``parts``)에 전체 행 수를 덧붙인다."""
    if len(rows) > MAX_ROWS:
        parts.append(f"표는 앞 {MAX_ROWS}행만 싣는다(전체 {len(rows)}행)")
        return rows[:MAX_ROWS]
    return rows


def query(ctx: dict[str, Any], name: str) -> dict[str, Any]:
    return ctx["results"].get(name) or {"ok": False, "hits": [], "error": "조회하지 않음"}


def minute_of(value: Any) -> datetime | None:
    try:
        return datetime.strptime(text(value), "%Y-%m-%d %H:%M")
    except ValueError:
        return None


def worst_window(points: list[tuple[datetime, int]], window: int) -> tuple[int, datetime | None]:
    """분 단위 (시각, 건수) 목록에서 ``window``분 구간(시작 분 포함, 시작+window분 미만)의 최대 합과 그 시작 시각."""
    points = sorted(points)
    best, start, j, total = 0, None, 0, 0
    for t, n in points:
        while j < len(points) and points[j][0] - t < timedelta(minutes=window):
            total += points[j][1]
            j += 1
        if total > best:
            best, start = total, t
        total -= n
    return best, start


def coverage(ctx: dict[str, Any]) -> tuple[list[str], str]:
    """(로그가 없는 날이 있는 호스트, 공백을 확인하지 못한 사유). 1부 판정은 이 둘을 결과에 붙인다."""
    hosts = {text(h) for h in ((ctx["settings"].get("collection_targets") or {}).get("hosts") or [])}
    gap = sorted(hosts & set(ctx.get("collection_gap") or ()))
    daily = ctx["results"].get(collection.HOSTS_DAILY)
    unknown = ""
    if hosts and not (daily or {}).get("ok"):
        unknown = f"로그가 없는 날을 확인하지 못함({(daily or {}).get('error') or '조회하지 않음'})"
    return gap, unknown


def whole_hour(value: Any, default: int) -> int:
    """업무시간 경계(정시). 8·'8'·'08:00'을 받는다. 정시가 아니거나 0~24 밖이면 오류다(시 단위 집계로 판정할 수 없다)."""
    if value is None or text(value) == "":
        return default
    hour, _sep, minute = text(value).partition(":")
    if not hour.isdigit() or (minute and minute.strip("0")) or not 0 <= int(hour) <= 24:
        raise ValueError(f"업무시간 경계는 정시여야 함: {value!r}")
    return int(hour)


class Calendar:
    """업무시간 판정: 평일 start~end시(정시, 끝 미포함) KST, 주말·연도별 휴일 목록. 기준은 ``settings['accounts']``."""

    def __init__(self, ctx: dict[str, Any]) -> None:
        cfg = ctx["settings"].get("accounts") or {}
        hours = cfg.get("business_hours") or {}
        self.start = whole_hour(hours.get("start"), 8)
        self.end = whole_hour(hours.get("end"), 20)
        self.year = text(ctx["period"].get("month"))[:4]
        self.holidays: set[str] | None = None  # None = 그 해 목록 없음(빈 목록과 다르다)
        for key, days in (cfg.get("holidays") or {}).items():
            if text(key) == self.year:  # YAML 키가 숫자든 문자열이든 같은 해다
                self.holidays = {text(d) for d in (days or [])}

    def kind(self, day: str, hour: int) -> str:
        """'주말'·'공휴일'·'야간' 또는 업무시간이면 ''."""
        try:
            weekday = date.fromisoformat(day).weekday()
        except ValueError:
            return ""
        if weekday >= 5:
            return "주말"
        if self.holidays and day in self.holidays:
            return "공휴일"
        return "야간" if hour < self.start or hour >= self.end else ""

    def criterion(self, what: str) -> str:
        if self.holidays is None:
            hol = f"{self.year}년 공휴일 목록 없음(공휴일은 판정에 반영되지 않음, 설정 log_review_holidays 또는 기준 목록 문서에 추가)"
        else:
            hol = f"{self.year}년 공휴일 {len(self.holidays)}일"
        return f"업무시간 평일 {self.start:02d}:00~{self.end:02d}:00 KST 밖, 주말, 공휴일의 {what}이 있으면 확인 필요. {hol}"

    def status(self) -> str:
        return AUTO if self.holidays is not None else PARTIAL


def hour_of(value: Any) -> tuple[str, int] | None:
    s = text(value)
    try:
        return s[:10], int(s[11:13])
    except ValueError:
        return None


def when(stamps: Iterable[str], limit: int = 6) -> list[str]:
    """일시 칸: 날짜별로 시각을 묶은 목록(``['10-12 20·21시', ...]``). 한도를 넘으면 끝에 '외 N건'을 따로 둔다."""
    ordered = sorted(stamps)
    by_day: dict[str, list[str]] = {}
    for s in ordered[:limit]:
        day, _sp, hour = s.partition(" ")
        by_day.setdefault(day[5:], []).append(hour)
    out = [f"{day} {'·'.join(hours)}시" for day, hours in by_day.items()]
    if len(ordered) > limit:
        out.append(f"외 {len(ordered) - limit}건")
    return out


def kinds_label(kinds: set[str]) -> str:
    return "·".join(k for k in ("주말", "공휴일", "야간") if k in kinds)
