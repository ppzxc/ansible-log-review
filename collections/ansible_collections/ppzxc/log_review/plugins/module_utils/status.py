"""3부 로그 관리 상태: 시각 동기·백업·보존·알림 이력(원본 host_audit_log_review_status).

조회는 점검 기간 안의 OpenObserve ``_search``뿐이다.
- 시각 동기: ``host_status_logs``의 ``kind='time_sync'`` 판독을 수집 대상 호스트와 대조한다. 판독이 없거나 도구가 없는 호스트는 '확인 불가'다.
- 백업: ``backup_logs``의 ``job='backup'`` 성공 일자·실패 건수와 유지보수·무결성 검사(``job<>'backup'``) 실패.
- 보존·알림 이력: 서버의 스트림 보존 설정과 알림 발생 이력은 ``_search``로 읽을 수 없다. 보존은 선언한 일수를 기준과 대조하는
  '일부 자동', 알림 이력은 '사람 대조'다.
기준 설정은 ``settings['log_management']``(``retention_days``, ``personal_info_system``, ``time_sync_max_offset_ms``)다.
"""

from __future__ import annotations

from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.collection import ranges
from ansible_collections.ppzxc.log_review.plugins.module_utils.common import NO_DATA, to_int
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    MANUAL,
    PARTIAL,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
    unavailable,
)

TIME_SYNC = "part3.time_sync"
TIME_SYNC_QUERY = "status_time_sync"
BACKUP = "part3.backup"
BACKUP_DAILY = "status_backup_daily"
BACKUP_OTHERS = "status_backup_other_failures"
_SIZE = 20000

DEFAULT_MAX_OFFSET_MS = 1000
UNVERIFIABLE = "확인 불가"
_NOT_QUERIED: dict[str, Any] = {"ok": False, "error": "조회하지 않음"}


def _settings(ctx: dict[str, Any]) -> dict[str, Any]:
    return ctx["settings"].get("log_management") or {}


def _hosts(ctx: dict[str, Any]) -> list[str]:
    return sorted({str(h) for h in ((ctx["settings"].get("collection_targets") or {}).get("hosts") or [])})


def _unverifiable(name: str, ctx: dict[str, Any], why: str) -> str:
    return f"{UNVERIFIABLE}(로그가 없는 날)" if name in ctx["collection_gap"] else f"{UNVERIFIABLE}({why})"


# ------------------------------------------------------------------ 시각 동기

TIME_SYNC_METHOD = "서버 상태 로그의 시각 동기 판독(5분 주기)을 서버별로 집계해 로그를 받기로 한 서버와 비교"
TIME_SYNC_COLUMNS = ["호스트", "판독", "동기", "미동기·오류", "최대 오차(ms)", "상태"]


def judge_time_sync(ctx: dict[str, Any]) -> dict[str, Any]:
    hosts = _hosts(ctx)
    if not hosts:
        return unavailable("수집 대상 목록 없음")
    r = ctx["results"].get(TIME_SYNC_QUERY) or _NOT_QUERIED
    if not r["ok"]:
        return failed(r["error"])
    limit = to_int(_settings(ctx).get("time_sync_max_offset_ms")) or DEFAULT_MAX_OFFSET_MS
    seen: dict[str, dict[str, Any]] = {}
    for h in r["hits"]:
        name = str(h.get("name") or "").strip()
        if not name:
            continue
        s = seen.setdefault(name, {"readings": 0, "synced": 0, "bad": 0, "no_tool": 0, "offset": None})
        n, status = to_int(h.get("readings")), str(h.get("sync_status") or "")
        s["readings"] += n
        s["synced" if status == "synced" else "no_tool" if status == "no_tool" else "bad"] += n
        try:  # 문자열·소수로 와도 오차를 0으로 읽지 않는다(to_int는 실패를 0으로 바꾼다)
            off = round(abs(float(h.get("max_offset_ms"))))
        except (TypeError, ValueError):
            continue
        s["offset"] = off if s["offset"] is None else max(s["offset"], off)
    rows: list[list[Any]] = []
    unknown = check = 0
    for name in hosts:
        seen_host = seen.get(name)
        if not seen_host or not seen_host["readings"]:
            rows.append([name, 0, 0, 0, NO_DATA, _unverifiable(name, ctx, "판독 없음")])
            unknown += 1
            continue
        s = seen_host
        if s["no_tool"] and not s["synced"] and not s["bad"]:
            state = _unverifiable(name, ctx, "동기 도구 없음")
            unknown += 1
        elif s["bad"] or s["no_tool"] or (s["offset"] is not None and s["offset"] > limit):
            state = VERDICT_CHECK
            check += 1
        else:
            state = VERDICT_OK
        offset = NO_DATA if s["offset"] is None else s["offset"]
        rows.append([name, s["readings"], s["synced"], s["bad"] + s["no_tool"], offset, state])
    return result(
        PARTIAL if unknown else AUTO,
        VERDICT_CHECK if (check or unknown) else VERDICT_OK,
        summary=f"대상 호스트 {len(hosts)}대 중 확인 필요 {check} · 확인 불가 {unknown}",
        columns=TIME_SYNC_COLUMNS,
        rows=rows,
        method=TIME_SYNC_METHOD,
        criterion=f'미동기·도구 없음·오류 판독이 있거나 오차 절댓값이 {limit}ms를 넘으면 "확인 필요", 판독이 없는 호스트는 "확인 불가"',
    )


# ------------------------------------------------------------------ 전월 백업 결과

BACKUP_METHOD = (
    "백업 로그의 결과를 서버·날짜별로 집계해 로그를 받기로 한 서버와 비교하고, 유지보수·무결성 검사 실패를 함께 센다"
)
BACKUP_CRITERION = '실패가 있거나, 성공한 백업이 없는 날이 있거나(누락), 유지보수·무결성 검사 실패가 있으면 "확인 필요"'
BACKUP_COLUMNS = ["대상", "성공 일수", "실패", "빈 날짜", "상태"]


def _success(value: Any) -> bool:
    return value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1")


def _backup_days(hits: list[dict[str, Any]]) -> tuple[dict[str, set[str]], dict[str, int]]:
    """호스트별 백업 성공 일자 집합과 실패 횟수."""
    ok_days: dict[str, set[str]] = {}
    failures: dict[str, int] = {}
    for h in hits:
        name, day, runs = str(h.get("name") or "").strip(), str(h.get("day") or "").strip(), to_int(h.get("runs"))
        if not name or not day or runs <= 0:
            continue
        if _success(h.get("success")):
            ok_days.setdefault(name, set()).add(day)
        else:
            failures[name] = failures.get(name, 0) + runs
    return ok_days, failures


def judge_backup(ctx: dict[str, Any]) -> dict[str, Any]:
    hosts = _hosts(ctx)
    if not hosts:
        return unavailable("수집 대상 목록 없음")
    daily = ctx["results"].get(BACKUP_DAILY) or _NOT_QUERIED
    others = ctx["results"].get(BACKUP_OTHERS) or _NOT_QUERIED
    if not daily["ok"]:
        return failed(daily["error"])
    all_days = ctx["period"]["days"]
    ok_days, failures = _backup_days(daily["hits"])
    rows: list[list[Any]] = []
    check = 0
    for name in hosts:
        days, failed_runs = ok_days.get(name, set()), failures.get(name, 0)
        missing = [d for d in all_days if d not in days]
        if not days:
            state = "성공 없음(로그가 없는 날)" if name in ctx["collection_gap"] else "성공 없음"
            gaps = "전체"
        else:
            gaps = ranges(missing) if missing else ""
            notes = ([f"실패 {failed_runs}회"] if failed_runs else []) + ([f"누락 {len(missing)}일"] if missing else [])
            state = ", ".join(notes) or VERDICT_OK
        check += state != VERDICT_OK
        rows.append([name, len(days), failed_runs, gaps, state])
    other_rows: list[list[Any]] = []
    if others["ok"]:
        for h in others["hits"]:
            n = to_int(h.get("failures"))
            if n > 0:
                other_rows.append([f"{h.get('job') or '-'}/{h.get('command') or '-'}", "-", n, "", f"실패 {n}회"])
    summary = f"대상 호스트 {len(hosts)}대 중 확인 필요 {check} (유지보수·무결성 검사 실패 {len(other_rows)}종)"
    if not others["ok"]:
        out = failed(f"유지보수·무결성 검사 결과 {others['error']}")
        out.update(
            summary=summary + " (조회한 부분만)",
            columns=BACKUP_COLUMNS,
            rows=rows,
            method=BACKUP_METHOD,
            criterion=BACKUP_CRITERION,
        )
        return out
    return result(
        AUTO,
        VERDICT_CHECK if check or other_rows else VERDICT_OK,
        summary=summary,
        columns=BACKUP_COLUMNS,
        rows=rows + sorted(other_rows),
        method=BACKUP_METHOD,
        criterion=BACKUP_CRITERION,
    )


# ------------------------------------------------------------------ 보존 기간

STANDARD_DAYS = 365  # 로그 1년(ISMS 2.9.4, 회사 로그 보관 정책)
PERSONAL_INFO_DAYS = 730  # 개인정보처리시스템 접속기록 2년(개인정보의 안전성 확보조치 기준)
RETENTION_COLUMNS = ["로그 종류(스트림)", "보존(일)", "기준(일)", "상태"]
RETENTION_METHOD = (
    "저장소에 선언된 로그 종류별 보존 기간을 기준과 비교. 서버의 실제 보존 설정은 조회 전용 경로로 읽을 수 없어 점검자가 "
    "OpenObserve 화면(스트림 상세의 Data Retention, 비어 있으면 서버 전역 값)에서 같은지 확인한다"
)


def judge_retention(ctx: dict[str, Any]) -> dict[str, Any]:
    settings = _settings(ctx)
    declared = settings.get("retention_days") or {}
    if not declared:
        return unavailable("보존 기간 설정 없음")
    pii = bool(settings.get("personal_info_system"))
    standard = PERSONAL_INFO_DAYS if pii else STANDARD_DAYS
    rows = [
        [str(s), to_int(declared[s]), standard, VERDICT_OK if to_int(declared[s]) >= standard else "기준 미달"]
        for s in sorted(declared)
    ]
    short = sum(r[3] != VERDICT_OK for r in rows)
    basis = "개인정보처리시스템 포함, 접속기록 2년" if pii else "개인정보처리시스템 없음, 1년"
    return result(
        PARTIAL,
        VERDICT_CHECK if short else VERDICT_OK,
        summary=f"로그 종류 {len(rows)}개 중 기준 미달 {short} (기준 {basis}). 서버 설정은 _search로 읽지 못해 점검자가 대조한다",
        columns=RETENTION_COLUMNS,
        rows=rows,
        method=RETENTION_METHOD,
        criterion=f"로그 종류마다 보존 {STANDARD_DAYS}일 이상(개인정보처리시스템 접속기록은 {PERSONAL_INFO_DAYS}일 이상)",
    )


# ------------------------------------------------------------------ 알림 이력


def judge_alert_history(ctx: dict[str, Any]) -> dict[str, Any]:
    return result(
        MANUAL,
        summary="알림 발생 이력은 OpenObserve 알림 기능에 있고 로그 스트림이 아니라서 조회 전용 경로(POST _search)로 읽을 수 없다",
        method="점검자가 OpenObserve 알림 화면의 이력에서 점검 기간의 발생을 알림 이름별로 센다. 같은 알림이 같은 대상에서 "
        "반복되면 원인이 풀렸는지, 조치 없이 닫힌 알림은 사유를 기록한다(docs/runbooks/alerts.md)",
        criterion="반복 발생·조치 없이 닫힌 알림이 있으면 소견에 사유를 적는다",
    )


QUERIES: dict[str, list[dict[str, Any]]] = {
    BACKUP: [
        {
            "name": BACKUP_DAILY,
            "size": _SIZE,
            "sql": "SELECT host AS name, date_format(_timestamp, '%Y-%m-%d', '{offset}') AS day, success, count(*) AS runs "
            "FROM \"backup_logs\" WHERE job = 'backup' GROUP BY name, day, success",
        },
        {
            "name": BACKUP_OTHERS,
            "size": 1000,
            "sql": 'SELECT job, command, count(*) AS failures FROM "backup_logs" '
            "WHERE job <> 'backup' AND success = false GROUP BY job, command",
        },
    ],
    TIME_SYNC: [
        {
            "name": TIME_SYNC_QUERY,
            "size": _SIZE,
            "sql": "SELECT host_name AS name, sync_status, count(*) AS readings, max(abs(offset_ms)) AS max_offset_ms "
            "FROM \"host_status_logs\" WHERE kind = 'time_sync' GROUP BY name, sync_status",
        },
    ],
}

JUDGES = {
    "part3.retention": judge_retention,
    "part3.alert_history": judge_alert_history,
    BACKUP: judge_backup,
    TIME_SYNC: judge_time_sync,
}
