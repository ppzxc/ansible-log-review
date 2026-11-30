"""1부 13번(같은 계정의 짧은 시간 sudo 집중)과 장비 관리자 로그인(FortiGate·syslog 스위치) 판정.

서버 sudo 성공(``security_logs``의 ``event_action='sudo'``·``event_outcome='success'``)을 계정·호스트·분(KST)별로 세어
같은 계정(호스트 무관)의 ``window_minutes``분 구간 최대 실행 수를 잰다. Ansible ``become``(명령에 ``BECOME-SUCCESS-``)은
조회에서 뺀다(매 실행이 기준을 넘는다). 기준은 ``ctx['settings']['command_burst']``(``threshold``·``window_minutes``,
기본 30회·2분).

장비 관리자 로그인(1·2·3·4·7·12번): 서버 판정은 다른 묶음이 하고, 이 모듈은 ``EXTENDS``로 그 결과에 장비 종류별 몫
(``sections``)을 덧붙인다. 기준은 ``ctx['settings']['devices']``:
- ``fortigate``·``switch``: 종류별 대상 장비 관리번호(인벤토리 그룹에서 온다. 로그의 ``device_id``). 비었거나 설정이 없으면 그 종류는
  '점검 불가(장비 그룹 비어 있음)'다(조용히 이상 없음이 아니다).
- ``parsing``: ``{종류: {항목 key: 'auto'|'partial'}}``. 없는 칸과 이 모듈에 판정이 없는 칸은 '점검 불가(파싱 없음)'다.
- ``admin_accounts``: ``[{'device', 'accounts'}]``(기준 목록 문서의 ``device_admin_accounts``). 없으면 1번은 로그인 계정을 모두
  '등록된 장비 관리자 계정 목록 없음'으로 싣고, 로그인이 없어도 확인 필요다.
업무시간·공휴일·2번 기준은 ``settings['accounts']``, 정상 접속 위치·12번 기준은 ``settings['sources']``를 서버와 같이 쓴다.

"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils import collection
from ansible_collections.ppzxc.log_review.plugins.module_utils import sources as _sources
from ansible_collections.ppzxc.log_review.plugins.module_utils.common import (
    FINDING_NOTE,
    GAP_NOTE,
    gap_label,
    to_int,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.hours import (
    HOUR,
    MINUTE,
    Calendar,
    cap_rows,
    coverage,
    hour_of,
    kinds_label,
    minute_of,
    query,
    text,
    when,
    worst_window,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    FAILED,
    PARTIAL,
    STATUS_LABELS,
    UNAVAILABLE,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
    split_summary,
)

COMMAND_BURST = "part1.command_burst"
SUDO_MINUTELY = "command_burst_sudo_minutely"
FORTIGATE, SWITCH = "fortigate", "switch"
_COLLECTION = {FORTIGATE: collection.FORTIGATE_DAILY, SWITCH: collection.SWITCH_DAILY}
FORTIGATE_LOGINS = "device_fortigate_logins"
FORTIGATE_CHANGES = "device_fortigate_changes"
SWITCH_FAILURES = "device_switch_login_failures"
SWITCH_CHANGES = "device_switch_config_changes"
_LIMIT = (
    "sudo 명령만 본다: sudo 없이 root 셸 안에서 실행한 명령, su 뒤의 명령, root 직접 로그인의 명령, 자동화 도구가 실행한 "
    "관리자 명령은 세지 않는다"
)

# FortiGate 관리자 로그인 결과: 파서가 붙이는 event_outcome을 쓰고, 그 필드가 없는 기록은 원문 status 키로 가른다.
# 어느 쪽도 아니면 ''(결과 모름: 이상 없음으로 세지 않는다).
_STATUS = "(body LIKE '% status=\"{0}\"%' OR body LIKE '% status={0} %')"
_OUTCOME = (
    "coalesce(event_outcome, CASE WHEN "
    + _STATUS.format("success")
    + " THEN 'success' WHEN "
    + _STATUS.format("failed")
    + " THEN 'failure' ELSE '' END)"
)
_FGT = "FROM \"security_logs\" WHERE service_name = 'fortigate-syslog' AND fortigate_log_subtype = 'system' "

QUERIES: dict[str, list[dict[str, Any]]] = {
    COMMAND_BURST: [
        {
            "name": SUDO_MINUTELY,
            "size": 50000,
            "sql": "SELECT host_name AS host, user_name AS user, " + MINUTE + " AS minute, count(*) AS runs "
            "FROM \"security_logs\" WHERE event_action = 'sudo' AND event_outcome = 'success' "
            "AND coalesce(process_command_line, '') NOT LIKE '%BECOME-SUCCESS-%' GROUP BY host, user, minute",
        }
    ],
    # 장비 몫의 조회. 관리자 로그인은 한 달 수십~수백 건이라 (장비, 계정, 접속 위치, 분, 결과) 묶음 하나로 1·2·3·7·12번을 모두 판정한다.
    "devices.fortigate": [
        {
            "name": FORTIGATE_LOGINS,
            "size": 50000,
            "sql": "SELECT coalesce(device_id, device_name) AS device, user_name AS user, source_address AS source, "
            + MINUTE
            + " AS minute, "
            + _OUTCOME
            + " AS outcome, count(*) AS logins, min(_timestamp) AS first_us, max(_timestamp) AS last_us "
            + _FGT
            + "AND event_action = 'login' GROUP BY device, user, source, minute, outcome",
        },
        {
            "name": FORTIGATE_CHANGES,
            "size": 20000,
            "sql": "SELECT coalesce(device_id, device_name) AS device, user_name AS user, " + HOUR + " AS hour, "
            "CASE WHEN body LIKE '%cfgpath=\"system.admin%' OR body LIKE '%cfgpath=\"system.accprofile%' "
            "THEN 'admin' ELSE 'config' END AS target, "
            "CASE WHEN body LIKE '% ui=\"ha_daemon\"%' OR body LIKE '% ui=ha_daemon %' THEN 'ha' ELSE '' END AS via, "
            "count(*) AS changes " + _FGT + "AND event_action IN ('edit', 'add', 'delete') "
            "GROUP BY device, user, hour, target, via",
        },
    ],
    "devices.switch": [
        {
            "name": SWITCH_FAILURES,
            "size": 20000,
            "sql": "SELECT coalesce(device_id, device_name) AS device, " + MINUTE + " AS minute, count(*) AS failures "
            "FROM \"system_logs\" WHERE service_name = 'switch-syslog' AND event_name = 'SEC_LOGIN-4-LOGIN_FAILED' "
            "GROUP BY device, minute",
        },
        {
            "name": SWITCH_CHANGES,
            "size": 20000,
            "sql": "SELECT coalesce(device_id, device_name) AS device, " + HOUR + " AS hour, count(*) AS changes "
            "FROM \"system_logs\" WHERE service_name = 'switch-syslog' AND event_name = 'SYS-5-CONFIG_I' "
            "GROUP BY device, hour",
        },
    ],
}


def judge_command_burst(ctx: dict[str, Any]) -> dict[str, Any]:
    cfg = ctx["settings"].get("command_burst") or {}
    threshold, window = to_int(cfg.get("threshold")) or 30, to_int(cfg.get("window_minutes")) or 2
    method = (
        "관리자 권한 명령(sudo) 성공 기록(자동화 도구가 실행한 명령 제외)을 계정·호스트·분 단위로 세어 "
        f"같은 계정(호스트 무관)의 {window}분 구간 최대 실행 수를 계산"
    )
    criterion = f"같은 계정이 {window}분 안에 sudo를 {threshold}회 이상 실행하면 확인 필요. {_LIMIT}"
    res = query(ctx, SUDO_MINUTELY)
    if not res["ok"]:
        return {**failed(res["error"]), "method": method, "criterion": criterion}
    per_minute: dict[str, dict[datetime, int]] = {}
    hosts: dict[str, set[str]] = {}
    totals: dict[str, int] = {}
    for h in res["hits"]:
        user, host, t, n = text(h.get("user")), text(h.get("host")), minute_of(h.get("minute")), to_int(h.get("runs"))
        if not (user and t is not None and n > 0):
            continue
        per_minute.setdefault(user, {})
        per_minute[user][t] = per_minute[user].get(t, 0) + n
        hosts.setdefault(user, set()).add(host)
        totals[user] = totals.get(user, 0) + n
    rows: list[list[Any]] = []
    for user in sorted(per_minute):
        worst, start = worst_window(list(per_minute[user].items()), window)
        if start is not None and worst >= threshold:
            rows.append(
                [
                    user,
                    worst,
                    start.strftime("%Y-%m-%d %H:%M"),
                    ", ".join(sorted(x for x in hosts[user] if x)),
                    totals[user],
                ]
            )
    gap, unknown = coverage(ctx)
    parts = [f"sudo를 실행한 계정 {len(per_minute)}개 중 기준 이상 {len(rows)}"]
    if gap:
        parts.append(f"{gap_label(gap)}는 그 날짜를 점검하지 못함")
    if unknown:
        parts.append(unknown)
    verdict = VERDICT_CHECK if (rows or gap or unknown) else VERDICT_OK
    note = FINDING_NOTE if rows else (GAP_NOTE if (gap or unknown) else "")
    return result(
        PARTIAL if (gap or unknown) else AUTO,
        verdict,
        summary=" · ".join(parts),
        columns=["계정", f"{window}분 내 최대 sudo", "처음 시각(KST)", "호스트", "전월 sudo 합계"] if rows else [],
        rows=rows,
        method=method,
        criterion=criterion,
        verdict_note=note if verdict == VERDICT_CHECK else "",
    )


JUDGES = {COMMAND_BURST: judge_command_burst}

# ------------------------------------------------------------------ 장비 관리자 로그인(1·2·3·4·7·12번)

KIND_TITLES = {FORTIGATE: "FortiGate", SWITCH: "스위치"}
NO_PARSING = "파싱 없음"
NO_DEVICES = "장비 그룹 비어 있음"
NOTE_NO_ADMIN_LIST = "등록된 장비 관리자 계정 목록 없음"
CHANGE_ADMIN = "관리자 계정·권한 변경"
CHANGE_CONFIG = "설정 변경(참고)"
CHANGE_HA = "HA 동기화(참고)"


def _section(
    kind: str,
    status: str,
    verdict: str = "",
    reason: str = "",
    summary: str = "",
    columns: list[str] | None = None,
    rows: list[list[Any]] | None = None,
    verdict_note: str = "",
) -> dict[str, Any]:
    label = STATUS_LABELS.get(status, status)
    if status in (UNAVAILABLE, FAILED) and reason:
        label = f"{label}({reason})"
    rows = [list(r) for r in (rows or [])]
    return {
        "kind": kind,
        "title": f"장비 관리자 로그인 — {KIND_TITLES[kind]}",
        "status": status,
        "status_label": label,
        "verdict": verdict if status in (AUTO, PARTIAL) else "",
        "summary": summary,
        "summary_lines": split_summary(summary),
        "verdict_note": verdict_note,
        "columns": list(columns or []) if rows else [],
        "rows": rows,
    }


def _finish(
    ctx: dict[str, Any],
    kind: str,
    devs: list[str],
    status: str,
    findings: Any,
    summary: str,
    columns: list[str],
    rows: list[list[Any]],
    unknown: int = 0,
) -> dict[str, Any]:
    """장비 몫의 판정: 수집 공백 장비와 결과를 알 수 없는 로그인이 있으면 '이상 없음'으로 단정하지 않는다(일부 자동, 확인 필요)."""
    gap = sorted(set(devs) & set(ctx["collection_gap"]))
    parts = [summary]
    if unknown:
        parts.append(f"결과를 알 수 없는 로그인 {unknown}건(성공·실패를 구분하지 못함)은 점검하지 못함")
    if gap:
        parts.append(f"{gap_label(gap, '장비')}는 그 날짜를 점검하지 못함")
    collected = ctx["results"].get(_COLLECTION[kind]) or {}
    blind = not collected.get(
        "ok"
    )  # 수집 공백 조회가 실패하면 공백 장비를 모른다: 로그가 없어 '이상 없음'이 될 수 있다
    if blind:
        parts.append(f"로그가 없는 날을 확인하지 못함({collected.get('error') or '조회하지 않음'})")
    if status == AUTO and (gap or unknown or blind):
        status = PARTIAL
    verdict = VERDICT_CHECK if (findings or gap or unknown or blind) else VERDICT_OK
    rows = cap_rows(rows, parts)
    note = FINDING_NOTE if findings else (GAP_NOTE if (gap or unknown or blind) else "")
    return _section(
        kind,
        status,
        verdict,
        summary=" · ".join(p for p in parts if p),
        columns=columns,
        rows=rows,
        verdict_note=note if verdict == VERDICT_CHECK else "",
    )


def _logins(ctx: dict[str, Any], devs: list[str]) -> tuple[tuple[list[dict[str, Any]], int] | None, str]:
    """FortiGate 관리자 로그인 조회 결과 중 대상 장비의 행. ((행 목록, 결과를 알 수 없는 로그인 수), '') 또는 (None, 조회 실패 사유)."""
    res = query(ctx, FORTIGATE_LOGINS)
    if not res["ok"]:
        return None, res["error"]
    wanted, rows, unknown = set(devs), [], 0
    for h in res["hits"]:
        device, n = text(h.get("device")), to_int(h.get("logins"))
        if device not in wanted or n <= 0:
            continue
        outcome = text(h.get("outcome"))
        if outcome not in ("success", "failure"):
            unknown += n
            continue
        first = to_int(h.get("first_us"))
        rows.append(
            {
                "device": device,
                "user": text(h.get("user")),
                "source": text(h.get("source")),
                "minute": text(h.get("minute")),
                "outcome": outcome,
                "logins": n,
                "first": first,
                "last": max(first, to_int(h.get("last_us"))),
            }
        )
    return (rows, unknown), ""


def _admin_accounts(ctx: dict[str, Any]) -> dict[str, set[str]]:
    """``device_admin_accounts``(``[{'device', 'accounts'}]``)를 ``{장비: 계정 집합}``으로. 없거나 형식이 틀리면 빈 표."""
    out: dict[str, set[str]] = {}
    value = (ctx["settings"].get("devices") or {}).get("admin_accounts")
    for entry in value if isinstance(value, list) else []:
        if isinstance(entry, dict) and text(entry.get("device")) and isinstance(entry.get("accounts"), list):
            out.setdefault(text(entry["device"]), set()).update(text(a) for a in entry["accounts"] if text(a))
    return out


def _failure_settings(ctx: dict[str, Any]) -> tuple[int, int]:
    cfg = ctx["settings"].get("accounts") or {}
    return to_int(cfg.get("failure_threshold")) or 5, to_int(cfg.get("failure_window_minutes")) or 10


def _fortigate_unauthorized(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    data, error = _logins(ctx, devs)
    if data is None:
        return _section(FORTIGATE, FAILED, reason=error)
    rows_in, unknown = data
    admins = _admin_accounts(ctx)
    counts: dict[tuple[str, str], int] = {}
    for r in rows_in:
        if r["outcome"] == "success" and r["user"]:
            key = (r["device"], r["user"])
            counts[key] = counts.get(key, 0) + r["logins"]
    rows: list[list[Any]] = []
    for (device, user), n in sorted(counts.items()):
        allowed = admins.get(device)
        if allowed is None:
            rows.append([device, user, n, NOTE_NO_ADMIN_LIST])
        elif user not in allowed:
            rows.append([device, user, n, ""])
    summary = f"관리자 로그인 성공한 장비·계정 조합 {len(counts)}개 중 등록된 관리 계정 밖 {len(rows)}개"
    if not admins:  # 목록이 없으면 로그인이 없어도 '이상 없음'으로 단정하지 않는다
        summary += f" · {NOTE_NO_ADMIN_LIST}"
    return _finish(
        ctx, FORTIGATE, devs, AUTO, rows or not admins, summary, ["장비", "계정", "로그인 수", "비고"], rows, unknown
    )


def _fortigate_failures(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    data, error = _logins(ctx, devs)
    if data is None:
        return _section(FORTIGATE, FAILED, reason=error)
    rows_in, unknown = data
    threshold, window = _failure_settings(ctx)
    series: dict[tuple[str, str], list[tuple[datetime, int]]] = {}
    for r in rows_in:
        t = minute_of(r["minute"])
        if r["outcome"] == "failure" and t is not None:
            series.setdefault((r["device"], r["user"] or "(계정 없음)"), []).append((t, r["logins"]))
    rows: list[list[Any]] = []
    for (device, user), points in sorted(series.items()):
        worst, start = worst_window(points, window)
        if start is not None and worst >= threshold:
            rows.append([device, user, worst, start.strftime("%Y-%m-%d %H:%M"), sum(n for _t, n in points)])
    summary = f"로그인 실패가 있는 장비·계정 {len(series)}개 중 기준({window}분 {threshold}회) 이상 {len(rows)}"
    columns = ["장비", "계정", f"{window}분 내 최대 실패", "처음 시각(KST)", "전월 실패 합계"]
    return _finish(ctx, FORTIGATE, devs, AUTO, rows, summary, columns, rows, unknown)


def _switch_failures(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    res = query(ctx, SWITCH_FAILURES)
    if not res["ok"]:
        return _section(SWITCH, FAILED, reason=res["error"])
    threshold, window = _failure_settings(ctx)
    wanted = set(devs)
    series: dict[str, list[tuple[datetime, int]]] = {}
    for h in res["hits"]:
        device, t, n = text(h.get("device")), minute_of(h.get("minute")), to_int(h.get("failures"))
        if device in wanted and t is not None and n > 0:
            series.setdefault(device, []).append((t, n))
    rows: list[list[Any]] = []
    for device, points in sorted(series.items()):
        worst, start = worst_window(points, window)
        if start is not None and worst >= threshold:
            rows.append([device, worst, start.strftime("%Y-%m-%d %H:%M"), sum(n for _t, n in points)])
    summary = (
        f"로그인 실패 기록이 있는 장비 {len(series)}대(기준 이상 {len(rows)}대, 기준: {window}분 안에 {threshold}회 이상) · "
        "스위치 로그는 계정과 접속 위치를 구분하지 못해 장비별로만 센다"
    )
    columns = ["장비", f"{window}분 내 최대 실패", "처음 시각(KST)", "전월 실패 합계"]
    return _finish(ctx, SWITCH, devs, PARTIAL, rows, summary, columns, rows)


def _fortigate_off_hours_login(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    data, error = _logins(ctx, devs)
    if data is None:
        return _section(FORTIGATE, FAILED, reason=error)
    rows_in, unknown = data
    cal = Calendar(ctx)
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows_in:
        at = hour_of(r["minute"][:13])
        if r["outcome"] != "success" or not at:
            continue
        kind = cal.kind(*at)
        if kind:
            e = found.setdefault((r["device"], r["user"]), {"kinds": set(), "count": 0, "stamps": set()})
            e["kinds"].add(kind)
            e["count"] += r["logins"]
            e["stamps"].add(f"{at[0]} {at[1]:02d}")
    rows: list[list[Any]] = [
        [device, user, kinds_label(e["kinds"]), e["count"], when(e["stamps"])]
        for (device, user), e in sorted(found.items())
    ]
    summary = f"업무시간 외 관리자 로그인 {sum(e['count'] for e in found.values())}건(장비·계정 {len(found)}개)"
    columns = ["장비", "계정", "구분", "접속 수", "일시(KST)"]
    return _finish(ctx, FORTIGATE, devs, cal.status(), rows, summary, columns, rows, unknown)


def _fortigate_off_hours_privilege(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    res = query(ctx, FORTIGATE_CHANGES)
    if not res["ok"]:
        return _section(FORTIGATE, FAILED, reason=res["error"])
    cal = Calendar(ctx)
    wanted = set(devs)
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for h in res["hits"]:
        device, at, n = text(h.get("device")), hour_of(h.get("hour")), to_int(h.get("changes"))
        if device not in wanted or not at or n <= 0:
            continue
        kind = cal.kind(*at)
        if not kind:
            continue
        if text(h.get("via")) == "ha":
            change = CHANGE_HA
        else:
            change = CHANGE_ADMIN if text(h.get("target")) == "admin" else CHANGE_CONFIG
        e = found.setdefault((device, text(h.get("user")), change), {"kinds": set(), "count": 0, "stamps": set()})
        e["kinds"].add(kind)
        e["count"] += n
        e["stamps"].add(f"{at[0]} {at[1]:02d}")
    rows: list[list[Any]] = []
    findings: list[list[Any]] = []
    for (device, user, change), e in sorted(found.items()):
        row = [device, user, change, kinds_label(e["kinds"]), e["count"], when(e["stamps"])]
        rows.append(row)
        if change == CHANGE_ADMIN:
            findings.append(row)
    summary = (
        f"업무시간 외 관리자 계정·권한 변경(cfgpath system.admin·system.accprofile) {sum(r[4] for r in findings)}건, "
        "그 밖의 설정 변경·HA 동기화는 참고 행"
    )
    columns = ["장비", "계정", "종류", "구분", "건수", "일시(KST)"]
    return _finish(ctx, FORTIGATE, devs, cal.status(), findings, summary, columns, rows)


def _switch_off_hours_privilege(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    res = query(ctx, SWITCH_CHANGES)
    if not res["ok"]:
        return _section(SWITCH, FAILED, reason=res["error"])
    cal = Calendar(ctx)
    wanted = set(devs)
    found: dict[str, dict[str, Any]] = {}
    for h in res["hits"]:
        device, at, n = text(h.get("device")), hour_of(h.get("hour")), to_int(h.get("changes"))
        if device not in wanted or not at or n <= 0:
            continue
        kind = cal.kind(*at)
        if kind:
            e = found.setdefault(device, {"kinds": set(), "count": 0, "stamps": set()})
            e["kinds"].add(kind)
            e["count"] += n
            e["stamps"].add(f"{at[0]} {at[1]:02d}")
    rows: list[list[Any]] = [
        [device, "설정 변경(SYS-5-CONFIG_I)", kinds_label(e["kinds"]), e["count"], when(e["stamps"])]
        for device, e in sorted(found.items())
    ]
    summary = (
        f"업무시간 외 설정 변경 {sum(r[3] for r in rows)}건. "
        "권한 변경과 다른 설정 변경을 구분하지 못하고 변경 주체(계정·주소)는 원문에만 있다"
    )
    return _finish(ctx, SWITCH, devs, PARTIAL, rows, summary, ["장비", "종류", "구분", "건수", "일시(KST)"], rows)


def _fortigate_unauthorized_source(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    ref = _sources._reference(ctx["settings"])
    if ref is None:
        return _section(FORTIGATE, FAILED, reason=_sources.REFERENCE_FAILURE)
    data, error = _logins(ctx, devs)
    if data is None:
        return _section(FORTIGATE, FAILED, reason=error)
    rows_in, unknown = data
    groups: dict[tuple[str, str, str], dict[str, int]] = {}
    for r in rows_in:
        if r["outcome"] != "success" or _sources._normal_name(r["source"], ref)[0]:
            continue
        e = groups.setdefault(
            (r["source"], r["device"], r["user"]), {"count": 0, "first": r["first"], "last": r["last"]}
        )
        e["count"] += r["logins"]
        e["first"], e["last"] = min(e["first"], r["first"]), max(e["last"], r["last"])
    rows: list[list[Any]] = []
    findings: list[list[Any]] = []
    for (source, device, user), e in sorted(groups.items()):
        managed = _sources._managed_host(source, ctx, ref)
        row = [
            source or "(접속 위치 없음)",
            device,
            user,
            e["count"],
            _sources._local(e["first"], ctx),
            _sources._local(e["last"], ctx),
            f"관리 호스트 {managed}" if managed else "",
        ]
        rows.append(row)
        if not managed:
            findings.append(row)
    summary = (
        f"허용된 접속 위치(IP) 목록 밖 관리자 로그인 {len(findings)}묶음"
        f"(관리 서버 주소에서 온 {len(rows) - len(findings)}묶음은 행에만 싣고 확인 필요로 세지 않음)"
    )
    columns = ["접속 위치", "장비", "계정", "건수", "처음", "마지막", "비고"]
    return _finish(ctx, FORTIGATE, devs, AUTO, findings, summary, columns, rows, unknown)


def _fortigate_multi_source(ctx: dict[str, Any], devs: list[str]) -> dict[str, Any]:
    ref = _sources._reference(ctx["settings"])
    if ref is None:
        return _section(FORTIGATE, FAILED, reason=_sources.REFERENCE_FAILURE)
    data, error = _logins(ctx, devs)
    if data is None:
        return _section(FORTIGATE, FAILED, reason=error)
    rows_in, unknown = data
    cfg = ctx["settings"].get("sources") or {}
    window = to_int(cfg.get("window_seconds")) or 120
    min_sources = to_int(cfg.get("min_sources")) or 2
    accounts: dict[str, list[dict[str, Any]]] = {}
    for r in rows_in:
        if r["outcome"] == "success":
            accounts.setdefault(r["user"], []).append(
                {"source": r["source"], "first": r["first"], "last": r["last"], "logins": r["logins"]}
            )
    rows: list[list[Any]] = []
    for user in sorted(accounts):
        buckets = sorted(accounts[user], key=lambda x: (x["first"], x["last"], x["source"]))
        for hit in _sources._hits_of_account(buckets, window * 1000000, min_sources):
            srcs = sorted({b["source"] for b in hit["buckets"]})
            rows.append(
                [
                    user,
                    _sources._local(hit["start"], ctx),
                    _sources._local(hit["end"], ctx),
                    ", ".join(_sources._label(s, ctx, ref) for s in srcs),
                    sum(b["logins"] for b in hit["buckets"]),
                ]
            )
    summary = f"같은 관리자 계정(장비 무관)이 {window}초 안에 접속 위치 {min_sources}개 이상: {len(rows)}건"
    return _finish(
        ctx, FORTIGATE, devs, AUTO, rows, summary, ["계정", "시작", "끝", "접속 위치", "건수"], rows, unknown
    )


# 항목 key -> {장비 종류: 판정}. 여기 없는 (종류, 항목)은 파싱 설정과 상관없이 '점검 불가(파싱 없음)'다.
DEVICE_JUDGES: dict[str, dict[str, Callable[[dict[str, Any], list[str]], dict[str, Any]]]] = {
    "part1.unauthorized_account": {FORTIGATE: _fortigate_unauthorized},
    "part1.login_failures": {FORTIGATE: _fortigate_failures, SWITCH: _switch_failures},
    "part1.off_hours_login": {FORTIGATE: _fortigate_off_hours_login},
    "part1.off_hours_privilege": {FORTIGATE: _fortigate_off_hours_privilege, SWITCH: _switch_off_hours_privilege},
    "part1.unauthorized_source": {FORTIGATE: _fortigate_unauthorized_source},
    "part1.multi_source_login": {FORTIGATE: _fortigate_multi_source},
}


def _device_sections(ctx: dict[str, Any], key: str) -> list[dict[str, Any]]:
    cfg = ctx["settings"].get("devices")
    cfg = cfg if isinstance(cfg, dict) else {}
    parsing = cfg.get("parsing") or {}
    out: list[dict[str, Any]] = []
    for kind in (FORTIGATE, SWITCH):
        devs = [text(d) for d in (cfg.get(kind) or []) if text(d)]
        judge = DEVICE_JUDGES[key].get(kind)
        if not devs:
            out.append(_section(kind, UNAVAILABLE, reason=NO_DEVICES))
        elif judge is None or (parsing.get(kind) or {}).get(key) not in (AUTO, PARTIAL):
            out.append(_section(kind, UNAVAILABLE, reason=NO_PARSING))
        else:
            out.append(judge(ctx, devs))
    return out


def _extend_with_devices(key: str) -> Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]:
    """다른 모듈이 판정한 서버 결과에 장비 관리자 로그인 몫을 덧붙인다.

    장비 몫 중 하나라도 자동 판정이 아니면(파싱 없음·일부 자동·조회 실패) 항목은 '일부 자동'이 되고, 장비 몫이 확인 필요이거나
    조회 실패면 항목 판정은 '확인 필요'다. 서버 결과가 조회 실패·점검 불가면 상태는 그대로 두고 장비 몫만 붙인다.
    """

    def extend(ctx: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
        sections = _device_sections(ctx, key)
        res = {**res, "sections": sections}
        note = "장비 관리자 로그인 — " + ", ".join(
            f"{KIND_TITLES[s['kind']]}: {s['status_label']}{', ' + s['verdict'] if s['verdict'] else ''}"
            for s in sections
        )
        res["summary_lines"] = [*(res.get("summary_lines") or []), note]
        res["summary"] = " · ".join(res["summary_lines"])
        if res["status"] in (AUTO, PARTIAL):
            if any(s["status"] != AUTO for s in sections):
                res["status"] = PARTIAL
            if any(s["verdict"] == VERDICT_CHECK or s["status"] == FAILED for s in sections):
                res["verdict"] = VERDICT_CHECK
        return res

    return extend


EXTENDS = {key: _extend_with_devices(key) for key in DEVICE_JUDGES}
