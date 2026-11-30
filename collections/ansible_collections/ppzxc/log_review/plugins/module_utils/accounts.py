"""1부 계정·시간 항목 1~5번 판정(원본 host_audit_log_review_accounts, 68f1421).

서버 sshd·sudo·su 기록(``security_logs``)과 auditd 계정 관리 기록으로 판정한다. 조회는 모두 OpenObserve에서 집계해서 받는다
(원시 이벤트를 받으면 자동화 로그인·sudo만으로 조회 한도에 닿는다). 시각은 수신 시각 ``_timestamp``의 KST다.

기준 ``ctx['settings']['accounts']``:
- ``hosts``: ``{호스트: {'declared', 'bootstrap', 'agents_only', 'inventory_accounts'}}``(``account_hosts``가 만든다).
  ``declared``가 ``None``(선언을 모름)이거나 목록에 없는 호스트는 'root만 허용'이 아니라 '등록 계정 미선언'이다.
- ``business_hours``(``{'start': 8, 'end': 20}``, 정시), ``holidays``(``{연도: ['YYYY-MM-DD', ...]}``), ``failure_threshold``·
  ``failure_window_minutes``. ``settings['personal_info_systems']``(호스트 이름 목록)가 없으면 '미지정'이다.

수집 공백(3부 1번) 호스트는 ``ctx['collection_gap']``로, 공백 조회를 못 한 경우는 3부 조회 결과로 알아 둘 다 '이상 없음'으로 단정하지 않는다.
shortcut: devices.py에도 같은 공백·업무시간·실패 구간 계산이 있다. 합치는 일은 이 두 모듈을 손볼 때 한다.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime, timedelta
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils import collection
from ansible_collections.ppzxc.log_review.plugins.module_utils.common import (
    FINDING_NOTE,
    GAP_NOTE,
    NO_DATA,
    PII_NO,
    PII_UNSET,
    PII_YES,
    gap_label,
    pii_cell,
    to_int,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    MANUAL,
    PARTIAL,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
)

ITEM_UNAUTHORIZED = "part1.unauthorized_account"
ITEM_FAILURES = "part1.login_failures"
ITEM_OFF_HOURS_LOGIN = "part1.off_hours_login"
ITEM_OFF_HOURS_PRIVILEGE = "part1.off_hours_privilege"
ITEM_ABSENTEE = "part1.absentee_login"

SUCCESS_HOURLY = "accounts_ssh_success_hourly"
FAILURE_MINUTELY = "accounts_ssh_failure_minutely"
INVALID_USER = "accounts_ssh_invalid_user"
PRIVILEGE_HOURLY = "accounts_privilege_hourly"
ACCOUNT_CHANGE_HOURLY = "accounts_account_change_hourly"

# 결과 행 수 한도. 닿으면 잘린 결과라 조회 실패다(normalize_results).
_SIZE = 50000
_FAILURE_SIZE = 100000
# 보고서 표에 싣는 행 수 한도(A4 인쇄). 넘으면 요약에 남은 수를 적는다.
MAX_ROWS = 200

_HOUR = "date_format(_timestamp, '%Y-%m-%d %H', '{offset}')"
_SUCCESS_QUERY: dict[str, Any] = {
    "name": SUCCESS_HOURLY,
    "size": _SIZE,
    "sql": "SELECT host_name AS host, user_name AS user, "
    + _HOUR
    + " AS hour, count(*) AS logins "
    + "FROM \"security_logs\" WHERE event_action = 'ssh_login' AND event_outcome = 'success' "
    + "GROUP BY host, user, hour",
}
_INVALID_QUERY: dict[str, Any] = {
    "name": INVALID_USER,
    "size": 5000,
    # "Invalid user" 줄만 센다: 같은 시도의 "Failed password for invalid user" 줄(event_outcome failure)과 이중 집계하지 않는다.
    "sql": "SELECT host_name AS host, count(*) AS attempts, count(DISTINCT user_name) AS users, "
    'count(DISTINCT source_address) AS sources FROM "security_logs" '
    "WHERE event_action = 'ssh_login' AND event_reason = 'invalid user' AND event_outcome IS NULL GROUP BY host",
}

_MINUTE = "date_format(_timestamp, '%Y-%m-%d %H:%M', '{offset}')"
_ACCOUNT_TYPES = (
    "ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "USER_MGMT", "GRP_MGMT",
    "USER_CHAUTHTOK", "GRP_CHAUTHTOK", "CHUSER_ID", "CHGRP_ID", "ACCT_LOCK", "ACCT_UNLOCK",
)  # fmt: skip
_FAILURE_QUERY: dict[str, Any] = {
    "name": FAILURE_MINUTELY,
    "size": _FAILURE_SIZE,
    "sql": "SELECT host_name AS host, user_name AS user, "
    + _MINUTE
    + " AS minute, count(*) AS failures "
    + "FROM \"security_logs\" WHERE event_action = 'ssh_login' AND event_outcome = 'failure' "
    + "AND (event_reason IS NULL OR event_reason <> 'invalid user') GROUP BY host, user, minute",
}
_PRIVILEGE_QUERY: dict[str, Any] = {
    "name": PRIVILEGE_HOURLY,
    "size": _SIZE,
    "sql": "SELECT host_name AS host, user_name AS user, event_action AS action, "
    + _HOUR
    + " AS hour, count(*) AS runs, "
    + "sum(CASE WHEN process_command_line LIKE '%BECOME-SUCCESS-%' THEN 1 ELSE 0 END) AS automation "
    + "FROM \"security_logs\" WHERE event_action IN ('sudo', 'su') AND event_outcome = 'success' "
    + "GROUP BY host, user, action, hour",
}
_ACCOUNT_CHANGE_QUERY: dict[str, Any] = {
    "name": ACCOUNT_CHANGE_HOURLY,
    "size": _SIZE,
    # 종류는 파싱된 audit_type 필드로 거른다(본문 LIKE는 한 달 범위가 프록시 쓰기 제한 30초를 넘는다).
    # 실행 계정(AUID)은 거른 소수 행에만 본문에서 뽑는다.
    "sql": "SELECT host_name AS host, audit_type AS kind, "
    "CASE WHEN body LIKE '%AUID=\"%' THEN substr(regexp_replace(body, '^.*AUID=\"([^\"]*)\".*$', '\\1'), 1, 40) "
    "ELSE '' END AS actor, " + _HOUR + ' AS hour, count(*) AS changes FROM "security_logs" '
    "WHERE service_name = 'audit' AND audit_type IN (" + ", ".join(f"'{t}'" for t in _ACCOUNT_TYPES) + ") "
    "GROUP BY host, kind, actor, hour",
}

QUERIES: dict[str, list[dict[str, Any]]] = {
    ITEM_UNAUTHORIZED: [_SUCCESS_QUERY, _INVALID_QUERY],
    ITEM_FAILURES: [_FAILURE_QUERY],
    ITEM_OFF_HOURS_PRIVILEGE: [_PRIVILEGE_QUERY, _ACCOUNT_CHANGE_QUERY],
}

NOTE_NO_LIST = "등록된 관리 계정 목록 없음(점검 대상 밖이거나 계정 정보를 얻지 못함)"
NOTE_GAP = "점검 기간 중 로그가 없는 날이 있어 그 날짜는 점검하지 못함(3부 1번 참조)"
REASON_UNDECLARED = "등록 계정 미선언"

Row = tuple[list[Any], str]  # (표 행, 비고)


# ------------------------------------------------------------------ 입력


def _query(ctx: dict[str, Any], name: str) -> dict[str, Any]:
    return ctx["results"].get(name) or {"ok": False, "hits": [], "error": "조회하지 않음"}


def _text(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _account_settings(ctx: dict[str, Any]) -> dict[str, Any]:
    return ctx["settings"].get("accounts") or {}


def _pii(ctx: dict[str, Any]) -> set[str] | None:
    """개인정보처리시스템 호스트 집합. 설정이 없으면 None('미지정')."""
    value = ctx["settings"].get("personal_info_systems")
    if value is None:
        return None
    return {_text(h) for h in value if _text(h)}


def _allowed(entry: Any) -> set[str] | None:
    """호스트 한 대의 허용 계정 집합. 알 수 없으면 None(root만 허용으로 읽지 않는다)."""
    if not isinstance(entry, dict):
        return None
    if entry.get("agents_only"):
        listed = entry.get("inventory_accounts")
        if listed is None:
            return None
        names = {_text(n) for n in listed}
    else:
        if entry.get("declared") is None:
            return None
        names = {_text(n) for n in entry["declared"]}
        names.add(_text(entry.get("bootstrap")))
    names.add("root")
    names.discard("")
    return names


def account_hosts(
    sources: dict[str, Any] | None, reference_accounts: dict[str, Any] | None = None
) -> dict[str, dict[str, Any]]:
    """호스트별 등록 관리 계정 입력(비밀 없는 이름만).

    ``sources``: ``{호스트: {'accounts': 인벤토리 accounts(이름 또는 {name, state}) 또는 None(선언 없음), 'admin_users': [...],
    'bootstrap': 이름, 'agents_only': bool}}``. ``reference_accounts``: 기준 목록 문서의 호스트별 허용 계정 ``{호스트: [이름]}``
    (에이전트만 설치된 호스트용). 선언이 없는 호스트(``accounts``가 ``None``)의 ``declared``는 ``None``이다.
    """
    out: dict[str, dict[str, Any]] = {}
    for host, raw in (sources or {}).items():
        src = raw or {}
        declared: set[str] | None = None
        if src.get("accounts") is not None or src.get("admin_users"):
            declared = {_text(n) for n in (src.get("admin_users") or [])}
            for account in src.get("accounts") or []:
                if isinstance(account, dict) and account.get("state", "present") != "absent":
                    declared.add(_text(account.get("name")))
                elif isinstance(account, str):
                    declared.add(_text(account))
            declared.discard("")
        listed = (reference_accounts or {}).get(_text(host))
        out[_text(host)] = {
            "declared": None if declared is None else sorted(declared),
            "bootstrap": _text(src.get("bootstrap")),
            "agents_only": bool(src.get("agents_only")),
            "inventory_accounts": None if listed is None else sorted({_text(n) for n in listed if _text(n)}),
        }
    return out


# ------------------------------------------------------------------ 공통 마무리


def _coverage(ctx: dict[str, Any]) -> tuple[list[str], str]:
    """(로그가 없는 날이 있는 호스트, 공백을 확인하지 못한 사유). 1부 판정은 이 둘을 결과에 붙인다."""
    hosts = {_text(h) for h in ((ctx["settings"].get("collection_targets") or {}).get("hosts") or [])}
    gap = sorted(hosts & set(ctx.get("collection_gap") or ()))
    daily = ctx["results"].get(collection.HOSTS_DAILY)
    unknown = ""
    if hosts and not (daily or {}).get("ok"):
        unknown = f"로그가 없는 날을 확인하지 못함({(daily or {}).get('error') or '조회하지 않음'})"
    return gap, unknown


def _names(hosts: list[str]) -> str:
    return ", ".join(hosts) if len(hosts) <= 3 else f"{len(hosts)}대"


def _finish(
    ctx: dict[str, Any],
    findings: list[Row],
    summary: str,
    columns: list[str],
    rows: list[Row],
    method: str,
    criterion: str,
    notes: tuple[str, ...] = (),
    undeclared: tuple[str, ...] = (),
    status: str = AUTO,
) -> dict[str, Any]:
    """판정 결과에 수집 공백 호스트와 개인정보처리시스템 표시를 붙인다. ``rows``의 첫 칸은 호스트다.

    공백 호스트는 발견 행이 없어도 행으로 남고, 공백이 있거나 등록 계정을 모르는 호스트가 있으면 '이상 없음'이 될 수 없다.
    """
    pii = _pii(ctx)
    gap, unknown = _coverage(ctx)
    out_rows: list[list[Any]] = []
    seen: set[str] = set()
    for row, note in rows:
        host = row[0]
        seen.add(host)
        extra = [n for n in (note, NOTE_GAP if host in gap else "") if n]
        out_rows.append([*row, pii_cell(pii, host), "; ".join(extra)])
    for host in gap:
        if host not in seen:
            out_rows.append([host, *[NO_DATA] * (len(columns) - 1), pii_cell(pii, host), NOTE_GAP])
    parts = [summary, *[n for n in notes if n]]
    if gap:
        parts.append(f"{gap_label(gap)}는 그 날짜를 점검하지 못함")
    if unknown:
        parts.append(unknown)
    if pii is None:
        parts.append("개인정보처리시스템 표시: 미지정")
    else:
        parts.append(
            f"개인정보처리시스템에 해당하는 행 {sum(1 for r in out_rows if r[0] in pii)}건(표의 개인정보처리시스템 칸 참고)"
        )
    if len(out_rows) > MAX_ROWS:
        parts.append(f"표는 앞 {MAX_ROWS}행만 싣는다(전체 {len(out_rows)}행)")
        out_rows = out_rows[:MAX_ROWS]
    if status == AUTO and (gap or unknown or undeclared):
        status = PARTIAL
    check = bool(findings or gap or unknown or undeclared)
    verdict = VERDICT_CHECK if check else VERDICT_OK
    note = FINDING_NOTE if findings else (GAP_NOTE if (gap or unknown or undeclared) else "")
    return result(
        status,
        verdict,
        reason=f"{REASON_UNDECLARED}: {_names(list(undeclared))}" if undeclared else "",
        summary=" · ".join(p for p in parts if p),
        columns=[*columns, "개인정보처리시스템", "비고"] if out_rows else [],
        rows=out_rows,
        method=method,
        criterion=criterion,
        verdict_note=note if verdict == VERDICT_CHECK else "",
    )


# ------------------------------------------------------------------ 1번 등록 계정 밖 로그인

ALLOWED_RULE = (
    "등록된 관리 계정: 운영자 계정·초기 접속용 계정·root(에이전트만 설치된 호스트는 자산 목록에 등록된 계정과 root). "
    "서버에 없는 계정으로 시도한 로그인은 1번과 별도 통계"
)


def judge_unauthorized(ctx: dict[str, Any]) -> dict[str, Any]:
    method = "서버 로그인 성공 기록을 호스트·계정별로 세어 호스트별 등록된 관리 계정과 비교"
    criterion = "등록된 관리 계정 밖 계정의 로그인 성공이 1건 이상이면 확인 필요. " + ALLOWED_RULE
    success = _query(ctx, SUCCESS_HOURLY)
    if not success["ok"]:
        out = failed(success["error"])
        out.update(method=method, criterion=criterion)
        return out
    hosts = _account_settings(ctx).get("hosts") or {}
    counts: dict[tuple[str, str], int] = {}
    for h in success["hits"]:
        key = (_text(h.get("host")), _text(h.get("user")))
        if key[0] and key[1]:
            counts[key] = counts.get(key, 0) + to_int(h.get("logins"))
    rows: list[Row] = []
    undeclared = {_text(h) for h in ((ctx["settings"].get("collection_targets") or {}).get("hosts") or [])}
    undeclared = {h for h in undeclared if _allowed(hosts.get(h)) is None}
    for (host, user), n in sorted(counts.items()):
        allowed = _allowed(hosts.get(host))
        if allowed is None:
            rows.append(([host, user, n], NOTE_NO_LIST))
            undeclared.add(host)
        elif user not in allowed:
            rows.append(([host, user, n], ""))
    invalid = _query(ctx, INVALID_USER)
    if invalid["ok"]:
        per_host = [h for h in invalid["hits"] if to_int(h.get("attempts")) > 0]
        stat = f"서버에 없는 계정으로 시도한 로그인 {sum(to_int(h.get('attempts')) for h in per_host)}건(호스트 {len(per_host)}대, 이 항목의 판정에는 넣지 않음)"
    else:
        stat = f"서버에 없는 계정으로 시도한 로그인 통계: 조회 실패({invalid['error']})"
    summary = f"로그인 성공한 호스트·계정 조합 {len(counts)}개 중 등록된 관리 계정 밖 {len(rows)}개"
    return _finish(
        ctx,
        rows,
        summary,
        ["호스트", "계정", "로그인 수"],
        rows,
        method,
        criterion,
        notes=(stat,),
        undeclared=tuple(sorted(undeclared)),
    )


def _minute(text: Any) -> datetime | None:
    try:
        return datetime.strptime(_text(text), "%Y-%m-%d %H:%M")
    except ValueError:
        return None


def _worst_window(points: list[tuple[datetime, int]], window: int) -> tuple[int, datetime | None]:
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


def judge_login_failures(ctx: dict[str, Any]) -> dict[str, Any]:
    cfg = _account_settings(ctx)
    threshold = to_int(cfg.get("failure_threshold")) or 5
    window = to_int(cfg.get("failure_window_minutes")) or 10
    method = f"로그인 실패 기록(서버에 없는 계정으로 시도한 로그인은 제외)을 호스트·계정·분 단위로 세어 {window}분 구간의 최대 실패 수를 계산"
    criterion = f"같은 계정·같은 호스트에서 {window}분 안에 {threshold}회 이상 실패하면 확인 필요"
    res = _query(ctx, FAILURE_MINUTELY)
    if not res["ok"]:
        out = failed(res["error"])
        out.update(method=method, criterion=criterion)
        return out
    series: dict[tuple[str, str], list[tuple[datetime, int]]] = {}
    for h in res["hits"]:
        key, t, n = (_text(h.get("host")), _text(h.get("user"))), _minute(h.get("minute")), to_int(h.get("failures"))
        if key[0] and key[1] and t is not None and n > 0:
            series.setdefault(key, []).append((t, n))
    rows: list[Row] = []
    for (host, user), points in sorted(series.items()):
        worst, start = _worst_window(points, window)
        if worst >= threshold and start is not None:
            rows.append(([host, user, worst, start.strftime("%Y-%m-%d %H:%M"), sum(n for _t, n in points)], ""))
    summary = f"실패가 있는 호스트·계정 {len(series)}개 중 기준 이상 {len(rows)}"
    columns = ["호스트", "계정", f"{window}분 내 최대 실패", "처음 시각(KST)", "전월 실패 합계"]
    return _finish(ctx, rows, summary, columns, rows, method, criterion)


# ------------------------------------------------------------------ 업무시간


def _whole_hour(value: Any, default: int) -> int:
    """업무시간 경계(정시). 8·'8'·'08:00'을 받는다. 정시가 아니거나 0~24 밖이면 오류다(시 단위 집계로 판정할 수 없다)."""
    if value is None or _text(value) == "":
        return default
    hour, _sep, minute = _text(value).partition(":")
    if not hour.isdigit() or (minute and minute.strip("0")) or not 0 <= int(hour) <= 24:
        raise ValueError(f"업무시간 경계는 정시여야 함: {value!r}")
    return int(hour)


class _Calendar:
    """업무시간 판정: 평일 start~end시(정시, 끝 미포함) KST, 주말·연도별 휴일 목록."""

    def __init__(self, ctx: dict[str, Any]) -> None:
        cfg = _account_settings(ctx)
        hours = cfg.get("business_hours") or {}
        self.start = _whole_hour(hours.get("start"), 8)
        self.end = _whole_hour(hours.get("end"), 20)
        self.year = _text(ctx["period"].get("month"))[:4]
        self.holidays: set[str] | None = None  # None = 그 해 목록 없음(빈 목록과 다르다)
        for key, days in (cfg.get("holidays") or {}).items():
            if _text(key) == self.year:  # YAML 키가 숫자든 문자열이든 같은 해다
                self.holidays = {_text(d) for d in (days or [])}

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


def _hour_of(text: Any) -> tuple[str, int] | None:
    text = _text(text)
    try:
        return text[:10], int(text[11:13])
    except ValueError:
        return None


def _when(stamps: list[str], limit: int = 6) -> list[str]:
    """일시 칸: 날짜별로 시각을 묶은 목록(``['10-12 20·21시', ...]``). 한도를 넘으면 끝에 '외 N건'을 따로 둔다."""
    stamps = sorted(stamps)
    by_day: dict[str, list[str]] = {}
    for s in stamps[:limit]:
        day, _sp, hour = s.partition(" ")
        by_day.setdefault(day[5:], []).append(hour)
    out = [f"{day} {'·'.join(hours)}시" for day, hours in by_day.items()]
    if len(stamps) > limit:
        out.append(f"외 {len(stamps) - limit}건")
    return out


def _kinds(kinds: set[str]) -> str:
    return "·".join(k for k in ("주말", "공휴일", "야간") if k in kinds)


def judge_off_hours_login(ctx: dict[str, Any]) -> dict[str, Any]:
    cal = _Calendar(ctx)
    method = "로그인 성공 기록을 호스트·계정·시간대별로 세어 업무시간 밖 시각만 추림"
    criterion = cal.criterion("로그인 성공")
    res = _query(ctx, SUCCESS_HOURLY)
    if not res["ok"]:
        out = failed(res["error"])
        out.update(method=method, criterion=criterion)
        return out
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for h in res["hits"]:
        host, user, at, n = _text(h.get("host")), _text(h.get("user")), _hour_of(h.get("hour")), to_int(h.get("logins"))
        if not (host and user and at and n > 0):
            continue
        kind = cal.kind(*at)
        if kind:
            e = found.setdefault((host, user), {"kinds": set(), "count": 0, "stamps": []})
            e["kinds"].add(kind)
            e["count"] += n
            e["stamps"].append(f"{at[0]} {at[1]:02d}")
    rows: list[Row] = [
        ([host, user, _kinds(e["kinds"]), e["count"], _when(e["stamps"])], "")
        for (host, user), e in sorted(found.items())
    ]
    summary = f"업무시간 외 로그인 {sum(e['count'] for e in found.values())}건(호스트·계정 {len(found)}개)"
    columns = ["호스트", "계정", "구분", "접속 수", "일시(KST)"]
    return _finish(ctx, rows, summary, columns, rows, method, criterion, status=cal.status())


def judge_off_hours_privilege(ctx: dict[str, Any]) -> dict[str, Any]:
    cal = _Calendar(ctx)
    method = (
        "관리자 권한 명령(sudo·su) 성공 기록과 계정 생성·변경 기록을 호스트·계정·시간대별로 세어 업무시간 밖만 추림. "
        "자동화 도구가 실행한 관리자 명령은 따로 센다"
    )
    criterion = (
        cal.criterion("관리자 권한 명령(sudo·su) 실행 또는 계정·권한 변경")
        + ". 자동화 도구가 실행한 건만 있는 행은 확인 필요로 세지 않는다"
    )
    privilege, changes = _query(ctx, PRIVILEGE_HOURLY), _query(ctx, ACCOUNT_CHANGE_HOURLY)
    bad = [r for r in (privilege, changes) if not r["ok"]]
    if bad:
        out = failed(bad[0]["error"])
        out.update(method=method, criterion=criterion)
        return out
    events = [
        (
            h.get("host"),
            h.get("user"),
            _text(h.get("action")),
            h.get("hour"),
            to_int(h.get("runs")),
            to_int(h.get("automation")),
        )
        for h in privilege["hits"]
    ]
    events += [
        (
            h.get("host"),
            h.get("actor") or "알 수 없음",
            f"계정 변경 {_text(h.get('kind'))}",
            h.get("hour"),
            to_int(h.get("changes")),
            0,
        )
        for h in changes["hits"]
    ]
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for host_raw, user_raw, kind_name, hour, n, automation in events:
        host, user, at = _text(host_raw), _text(user_raw), _hour_of(hour)
        if not (host and user and kind_name and at and n > 0):
            continue
        kind = cal.kind(*at)
        if kind:
            e = found.setdefault((host, user, kind_name), {"kinds": set(), "count": 0, "automation": 0, "stamps": []})
            e["kinds"].add(kind)
            e["count"] += n
            e["automation"] += min(automation, n)
            e["stamps"].append(f"{at[0]} {at[1]:02d}")
    rows: list[Row] = []
    findings: list[Row] = []
    for (host, user, kind_name), e in sorted(found.items()):
        row: Row = (
            [host, user, kind_name, _kinds(e["kinds"]), e["count"], e["automation"], _when(e["stamps"])],
            "",
        )
        rows.append(row)
        if e["count"] > e["automation"]:
            findings.append(row)
    summary = (
        f"업무시간 외 권한 사용·변경 {sum(e['count'] for e in found.values())}건"
        f"(자동화 {sum(e['automation'] for e in found.values())}건), 행 {len(rows)}"
    )
    columns = ["호스트", "계정", "종류", "구분", "건수", "자동화(Ansible)", "일시(KST)"]
    return _finish(ctx, findings, summary, columns, rows, method, criterion, status=cal.status())


# ------------------------------------------------------------------ 5번 사람 대조


def judge_absentee_login(ctx: dict[str, Any]) -> dict[str, Any]:
    method = "로그인 성공 기록을 계정별 접속일·호스트로 정리. 휴직자·휴가자 명단은 수집하지 않으므로 점검자가 명단과 대조한다"
    criterion = "계정별 접속일이 휴직·휴가 기간과 겹치면 확인 필요(사람 대조)"
    res = _query(ctx, SUCCESS_HOURLY)
    if not res["ok"]:
        out = failed(res["error"])
        out.update(method=method, criterion=criterion)
        return out
    per_user: dict[str, dict[str, set[str]]] = {}
    for h in res["hits"]:
        host, user, at = _text(h.get("host")), _text(h.get("user")), _hour_of(h.get("hour"))
        if host and user and at and to_int(h.get("logins")) > 0:
            e = per_user.setdefault(user, {"days": set(), "hosts": set()})
            e["days"].add(at[0])
            e["hosts"].add(host)
    pii = _pii(ctx)
    rows: list[list[Any]] = []
    for user, e in sorted(per_user.items()):
        mark = PII_UNSET if pii is None else (PII_YES if e["hosts"] & pii else PII_NO)
        rows.append([user, len(e["days"]), [d[5:] for d in sorted(e["days"])], ", ".join(sorted(e["hosts"])), mark])
    gap, unknown = _coverage(ctx)
    parts = [f"로그인 계정 {len(per_user)}개"]
    if gap:
        parts.append(f"{gap_label(gap)}는 접속일이 빠졌을 수 있음")
    if unknown:
        parts.append(unknown)
    if pii is None:
        parts.append("개인정보처리시스템 표시: 미지정")
    if len(rows) > MAX_ROWS:
        parts.append(f"표는 앞 {MAX_ROWS}행만 싣는다(전체 {len(rows)}행)")
        rows = rows[:MAX_ROWS]
    columns = ["계정", "접속일 수", "접속일", "호스트", "개인정보처리시스템 접속"]
    return result(
        MANUAL,
        summary=" · ".join(parts),
        columns=columns if rows else [],
        rows=rows,
        method=method,
        criterion=criterion,
    )


JUDGES: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    ITEM_UNAUTHORIZED: judge_unauthorized,
    ITEM_FAILURES: judge_login_failures,
    ITEM_OFF_HOURS_LOGIN: judge_off_hours_login,
    ITEM_OFF_HOURS_PRIVILEGE: judge_off_hours_privilege,
    ITEM_ABSENTEE: judge_absentee_login,
}
