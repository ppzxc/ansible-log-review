"""3부 1번 수집 공백(원본 host_audit_log_review_collection).

수집 대상 호스트·장비·Forgejo 인스턴스 중 점검 기간에 로그가 하루도 없거나(전월 로그 없음) 중간에 하루 이상 비는(끊김) 것을 찾는다.
- 호스트: ``system_logs``의 ``host_name``(인벤토리 호스트명 = 관리번호)별 KST 일자 건수.
- 장비: 스위치(``system_logs``)와 FortiGate(``security_logs``)의 ``coalesce(device_id, device_name)``별 일자 건수.
  두 스트림 중 어디든 있으면 그날은 수집된 것이다.
- Forgejo: ``app_logs``의 ``host_name``(인스턴스 관리번호)별 일자 건수 (service_name = 'app-forgejo').
수집 대상은 ``settings['collection_targets']``(``{'hosts': [...], 'devices': [...]}``)이고 인벤토리 그룹에서 온다.
Forgejo 인스턴스는 ``settings['forgejo']['instances']``에서 온다.
공백 이름 집합은 ``ctx['collection_gap']``에 남아 1부·4부 판정이 '이상 없음'으로 단정하지 않게 한다.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.common import to_int
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
    unavailable,
)

ITEM = "part3.collection_gap"
HOSTS_DAILY = "collection_hosts_daily"
SWITCH_DAILY = "collection_switch_daily"
FORTIGATE_DAILY = "collection_fortigate_daily"
FORGEJO_DAILY = "forgejo_daily"
# 일자별 집계라 행 수는 (대상 수 x 31)이다. 한도에 닿으면 조회 실패가 된다(normalize_results).
_SIZE = 20000

_DAY = "date_format(_timestamp, '%Y-%m-%d', '{offset}') AS day, count(*) AS records "
QUERIES: dict[str, list[dict[str, Any]]] = {
    ITEM: [
        {
            "name": HOSTS_DAILY,
            "size": _SIZE,
            "sql": "SELECT host_name AS name, " + _DAY + 'FROM "system_logs" GROUP BY name, day',
        },
        {
            "name": SWITCH_DAILY,
            "size": _SIZE,
            "sql": "SELECT coalesce(device_id, device_name) AS name, "
            + _DAY
            + "FROM \"system_logs\" WHERE service_name = 'switch-syslog' GROUP BY name, day",
        },
        {
            "name": FORTIGATE_DAILY,
            "size": _SIZE,
            "sql": "SELECT coalesce(device_id, device_name) AS name, "
            + _DAY
            + "FROM \"security_logs\" WHERE service_name = 'fortigate-syslog' GROUP BY name, day",
        },
        {
            "name": FORGEJO_DAILY,
            "size": 10000,
            "sql": "SELECT host_name AS name, "
            + _DAY
            + "FROM \"app_logs\" WHERE service_name = 'app-forgejo' GROUP BY name, day",
        },
    ]
}

METHOD = "로그를 받기로 한 서버·장비별로 날짜마다 로그가 있는지 확인"
CRITERION = (
    '점검 기간 중 로그가 하루도 없으면 "점검 기간 내내 로그 없음", 하루 이상 빈 날이 있으면 "일부 날짜 로그 없음"'
)
COLUMNS = ["구분", "이름", "상태", "빈 날짜", "빈 일수"]


def _days_by_name(hits: list[dict[str, Any]]) -> dict[str, set[str]]:
    seen: dict[str, set[str]] = {}
    for h in hits:
        name, day = str(h.get("name") or "").strip(), str(h.get("day") or "").strip()
        if name and day and to_int(h.get("records")) > 0:
            seen.setdefault(name, set()).add(day)
    return seen


def ranges(days: list[str]) -> str:
    """['2026-10-03','2026-10-04','2026-10-05','2026-10-20'] -> '10-03~10-05, 10-20'."""
    runs: list[list[str]] = []
    for d in sorted(days):
        if runs and (date.fromisoformat(d) - date.fromisoformat(runs[-1][-1])).days == 1:
            runs[-1].append(d)
        else:
            runs.append([d])
    return ", ".join(r[0][5:] if len(r) == 1 else f"{r[0][5:]}~{r[-1][5:]}" for r in runs)


def _gap_rows(kind: str, targets: list[str], seen: dict[str, set[str]], all_days: list[str]) -> list[list[Any]]:
    rows: list[list[Any]] = []
    for name in sorted(set(targets)):
        days = seen.get(name, set())
        if not days:
            rows.append([kind, name, "점검 기간 내내 로그 없음", "전체", len(all_days)])
            continue
        missing = [d for d in all_days if d not in days]
        if missing:
            rows.append([kind, name, "일부 날짜 로그 없음", ranges(missing), len(missing)])
    return rows


def judge_collection_gap(ctx: dict[str, Any]) -> dict[str, Any]:
    targets = ctx["settings"].get("collection_targets") or {}
    hosts = [str(h) for h in (targets.get("hosts") or [])]
    devices = [str(d) for d in (targets.get("devices") or [])]
    forgejo_cfg = ctx["settings"].get("forgejo") or {}
    forgejo_instances = [str(i) for i in (forgejo_cfg.get("instances") or [])]
    if not hosts and not devices and not forgejo_instances:
        return unavailable("수집 대상 목록 없음")
    results, all_days = ctx["results"], ctx["period"]["days"]
    problems: list[str] = []
    rows: list[list[Any]] = []

    # 호스트 수집 공백
    if hosts:
        r = results.get(HOSTS_DAILY) or {"ok": False, "error": "조회하지 않음"}
        if r["ok"]:
            rows += _gap_rows("호스트", hosts, _days_by_name(r["hits"]), all_days)
        else:
            problems.append(f"호스트 로그 {r['error']}")

    # 장비 수집 공백
    if devices:
        rows, problems = _process_devices(results, devices, all_days, rows, problems)

    # Forgejo 수집 공백
    if forgejo_instances:
        r = results.get(FORGEJO_DAILY) or {"ok": False, "error": "조회하지 않음"}
        if r["ok"]:
            rows += _gap_rows("Forgejo", forgejo_instances, _days_by_name(r["hits"]), all_days)
        else:
            problems.append(f"Forgejo 로그 {r['error']}")

    ctx["collection_gap"].update(r[1] for r in rows)
    # summary: Forgejo가 0개면 표시하지 않음
    summary = f"대상 호스트 {len(hosts)}대 · 장비 {len(devices)}대"
    if forgejo_instances:
        summary += f" · Forgejo {len(forgejo_instances)}개"
    summary += f" 중 공백 {len(rows)}"
    columns = COLUMNS if rows else []
    if problems:
        out = failed("; ".join(problems))
        out.update(summary=summary + " (조회한 부분만)", columns=columns, rows=rows, method=METHOD, criterion=CRITERION)
        return out
    return result(
        AUTO,
        VERDICT_CHECK if rows else VERDICT_OK,
        summary=summary,
        columns=columns,
        rows=rows,
        method=METHOD,
        criterion=CRITERION,
    )


def _process_devices(
    results: dict[str, Any],
    devices: list[str],
    all_days: list[str],
    rows: list[list[Any]],
    problems: list[str],
) -> tuple[list[list[Any]], list[str]]:
    """장비 수집 공백 처리."""
    dev = [results.get(n) or {"ok": False, "error": "조회하지 않음"} for n in (SWITCH_DAILY, FORTIGATE_DAILY)]
    bad = [r for r in dev if not r["ok"]]
    if bad:
        problems.append(f"장비 로그 {bad[0]['error']}")
        return rows, problems
    seen: dict[str, set[str]] = {}
    for r in dev:
        for name, days in _days_by_name(r["hits"]).items():
            seen.setdefault(name, set()).update(days)
    rows += _gap_rows("장비", devices, seen, all_days)
    return rows, problems


JUDGES = {ITEM: judge_collection_gap}
