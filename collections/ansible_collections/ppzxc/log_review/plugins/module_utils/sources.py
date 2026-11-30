"""1부 6·7·12번 판정(출발지). 12번은 짧은 시간에 한 계정이 여러 접속 위치에서 로그인한 경우다.

서버 sshd 로그인 성공(``security_logs``의 ``event_action='ssh_login'``·``event_outcome='success'``)만 본다.

기준은 ``ctx['settings']['sources']``:
- ``reference``: 기준 목록 문서. 없거나(``None``) 형식이 틀리면 세 항목 모두 '조회 실패(기준 목록)'다. ``normal_sources``는
  정상 접속 위치 ``[{address, name}]``(IP 또는 CIDR), ``internal_addresses``는 인벤토리로 계산되지 않는 내부 주소 대응
  ``[{address, host}]``, ``personal_info_systems``는 관리번호 목록(없으면 행의 표시가 '미지정'), ``excluded_sources``는
  6·7번에서 뺄 예외 접속 위치 ``[{address, name}]``다(뺀 로그인 묶음 수는 요약에 '예외 N건').
- ``managed_addresses``: 인벤토리에서 계산한 내부 주소 대응 ``{주소: 관리번호}``.
- ``window_seconds``·``min_sources``: 임곗값(기본 120초·접속 위치 2개).

수집 공백(3부 1번) 호스트가 있으면 그 호스트는 그 날짜를 점검하지 못한 것이라 '일부 자동'으로 낮춘다.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.common import (
    FINDING_NOTE,
    gap_label,
    pii_cell,
    to_int,
    tz,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    PARTIAL,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
)

RELOGIN = "part1.relogin_from_managed_host"
UNAUTHORIZED = "part1.unauthorized_source"
MULTI = "part1.multi_source_login"
LOGINS = "source_logins"
LOGIN_MINUTES = "source_login_minutes"
REFERENCE_FAILURE = "기준 목록"

_SUCCESS = "FROM \"security_logs\" WHERE event_action = 'ssh_login' AND event_outcome = 'success' "
# 한도에 닿으면 잘린 결과로 판정하지 않고 '조회 실패(결과가 조회 한도…)'가 된다(normalize_results).
# 6·7번은 (대상 호스트, 계정, 접속 위치) 묶음이라 행 수가 작다. 12번은 분 단위 묶음이라 많아질 수 있다.
QUERIES: dict[str, list[dict[str, Any]]] = {
    RELOGIN: [
        {
            "name": LOGINS,
            "size": 20000,
            "sql": "SELECT host_name, user_name, source_address, count(*) AS logins, min(_timestamp) AS first_us, "
            "max(_timestamp) AS last_us " + _SUCCESS + "GROUP BY host_name, user_name, source_address",
        }
    ],
    MULTI: [
        {
            "name": LOGIN_MINUTES,
            "size": 50000,
            "sql": "SELECT user_name, source_address, date_format(_timestamp, '%Y-%m-%d %H:%M', '{offset}') AS minute, "
            "count(*) AS logins, min(_timestamp) AS first_us, max(_timestamp) AS last_us "
            + _SUCCESS
            + "GROUP BY user_name, source_address, minute",
        }
    ],
}

COLUMNS = ["계정", "시작", "끝", "접속 위치", "건수"]
METHOD = (
    "로그인 성공 기록을 계정·접속 위치·분 단위로 모아(분마다 처음·마지막 시각) 같은 계정의 "
    "서로 다른 접속 위치 로그인 간격을 잰다. 계정은 서버를 가리지 않는 로그인 이름이다"
)

_Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def _network(text: Any) -> _Net:
    return ipaddress.ip_network(str(text).strip(), strict=False)


def _reference(settings: dict[str, Any]) -> dict[str, Any] | None:
    """기준 목록 문서를 판정용으로 바꾼다. 문서가 없거나 형식이 틀리면 ``None``(조용히 빈 목록으로 판정하지 않는다)."""
    ref = (settings.get("sources") or {}).get("reference")
    if not isinstance(ref, dict) or not isinstance(ref.get("normal_sources"), list) or not ref["normal_sources"]:
        return None
    try:
        normal = [(_network(s["address"]), str(s.get("name") or "")) for s in ref["normal_sources"]]
        internal = [(_network(s["address"]), str(s["host"])) for s in (ref.get("internal_addresses") or [])]
        pii = None if ref.get("personal_info_systems") is None else {str(h) for h in ref["personal_info_systems"]}
        excluded = [_network(s["address"]) for s in (ref.get("excluded_sources") or [])]
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return {"normal": normal, "internal": internal, "pii": pii, "excluded": excluded}


def _is_excluded(address: str, ref: dict[str, Any]) -> bool:
    ip = _ip(address)
    return ip is not None and any(ip.version == net.version and ip in net for net in ref["excluded"])


def _ip(text: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """주소 문자열을 주소 값으로. IPv4-mapped IPv6 표기는 IPv4로 접는다."""
    try:
        ip = ipaddress.ip_address(str(text or "").strip())
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def _managed_host(address: str, ctx: dict[str, Any], ref: dict[str, Any]) -> str:
    """접속 위치 주소가 관리 호스트의 것이면 그 관리번호. 인벤토리 계산 값이 먼저, 그다음 문서의 내부 주소 대응."""
    managed = (ctx["settings"].get("sources") or {}).get("managed_addresses") or {}
    ip = _ip(address)
    if ip is None:
        return ""
    if managed.get(str(ip)):
        return str(managed[str(ip)])
    for net, host in ref["internal"]:
        if ip.version == net.version and ip in net:
            return str(host)
    return ""


def _normal_name(address: str, ref: dict[str, Any]) -> tuple[bool, str]:
    ip = _ip(address)
    if ip is None:
        return False, ""
    for net, name in ref["normal"]:
        if ip.version == net.version and ip in net:
            return True, str(name)
    return False, ""


def _label(address: str, ctx: dict[str, Any], ref: dict[str, Any]) -> str:
    host = _managed_host(address, ctx, ref)
    if host:
        return f"{address}({host})"
    normal, name = _normal_name(address, ref)
    return f"{address}({name})" if normal and name else (address or "(접속 위치 없음)")


def _local(us: Any, ctx: dict[str, Any]) -> str:
    stamp = to_int(us)
    if not stamp:
        return ""
    zone = tz(ctx["period"].get("timezone"))
    return datetime.fromtimestamp(stamp / 1000000.0, tz=UTC).astimezone(zone).strftime("%Y-%m-%d %H:%M")


def _hits_of_account(buckets: list[dict[str, Any]], window_us: int, min_sources: int) -> list[dict[str, Any]]:
    """시간순 분 묶음에서 window 안에 접속 위치가 min_sources개 이상 모이는 구간들을 겹치면 합쳐 돌려준다."""
    found: list[dict[str, Any]] = []
    for i, b in enumerate(buckets):
        group = [i]
        for j in range(i + 1, len(buckets)):
            # 시작 시각순이라 이 묶음이 window를 넘으면 뒤의 것도 넘는다. 간격은 앞 묶음의 마지막 로그인부터 잰다.
            if buckets[j]["first"] - b["last"] > window_us:
                break
            group.append(j)
        if len({buckets[k]["source"] for k in group}) < min_sources:
            continue
        start, end = min(buckets[k]["first"] for k in group), max(buckets[k]["last"] for k in group)
        if found and start <= found[-1]["end"]:
            found[-1]["end"] = max(found[-1]["end"], end)
            found[-1]["index"].update(group)
        else:
            found.append({"start": start, "end": end, "index": set(group)})
    for hit in found:
        hit["buckets"] = [buckets[k] for k in sorted(hit.pop("index"))]
    return found


def _verdict(
    rows: list[list[Any]], ctx: dict[str, Any], summary: str, columns: list[str], method: str, criterion: str
) -> dict[str, Any]:
    """행이 있으면 확인 필요. 수집 공백 호스트는 그 날짜를 점검하지 못했으므로 '일부 자동'이다."""
    hosts = {str(h) for h in ((ctx["settings"].get("collection_targets") or {}).get("hosts") or [])}
    gap = sorted(n for n in ctx["collection_gap"] if n in hosts)
    if gap:
        summary += f" · {gap_label(gap)}는 그 날짜를 점검하지 못함"
    return result(
        PARTIAL if gap else AUTO,
        VERDICT_CHECK if rows else VERDICT_OK,
        summary=summary,
        columns=columns if rows else [],
        rows=rows,
        method=method,
        criterion=criterion,
        verdict_note=FINDING_NOTE if rows else "",
    )


def _with_exceptions(summary: str, count: int) -> str:
    return summary + (f" · 예외 {count}건" if count else "")


RELOGIN_COLUMNS = ["접속한 서버", "접속 위치", "대상 호스트", "개인정보처리시스템", "계정", "건수", "처음", "마지막"]
RELOGIN_METHOD = "로그인 성공 기록을 대상 호스트·계정·접속 위치별로 모아 접속 위치가 관리 서버 주소인 것을 고른다"
RELOGIN_CRITERION = "접속 위치가 다른 관리 서버인 로그인 성공이 있으면 확인 필요(같은 서버 자신에게서 온 로그인은 제외)"


def judge_relogin(ctx: dict[str, Any]) -> dict[str, Any]:
    ref = _reference(ctx["settings"])
    if ref is None:
        return failed(REFERENCE_FAILURE)
    r = ctx["results"].get(LOGINS) or {"ok": False, "error": "조회하지 않음"}
    if not r["ok"]:
        return failed(r["error"])
    rows: list[list[Any]] = []
    excepted = 0
    for h in r["hits"]:
        target, source = str(h.get("host_name") or ""), str(h.get("source_address") or "")
        origin = _managed_host(source, ctx, ref)
        if not origin or origin == target:
            continue
        if _is_excluded(source, ref):
            excepted += 1
            continue
        rows.append(
            [
                origin,
                source,
                target,
                pii_cell(ref["pii"], target),
                str(h.get("user_name") or ""),
                to_int(h.get("logins")),
                _local(h.get("first_us"), ctx),
                _local(h.get("last_us"), ctx),
            ]
        )
    rows.sort(key=lambda x: (x[0], x[2], x[4], x[1]))
    summary = _with_exceptions(f"관리 호스트에서 온 로그인 {len(rows)}묶음(출발·대상 호스트·계정별)", excepted)
    return _verdict(rows, ctx, summary, RELOGIN_COLUMNS, RELOGIN_METHOD, RELOGIN_CRITERION)


UNAUTHORIZED_COLUMNS = ["접속 위치", "대상 호스트", "개인정보처리시스템", "계정", "건수", "처음", "마지막"]
UNAUTHORIZED_METHOD = "로그인 성공 기록의 접속 위치를 허용된 접속 위치(IP) 목록과 비교"
UNAUTHORIZED_CRITERION = (
    "허용된 접속 위치(IP) 목록 밖에서 온 로그인 성공이 있으면 확인 필요. 접속 위치가 관리 서버 주소인 로그인은 6번에서 보고 "
    "여기서는 뺀다"
)


def judge_unauthorized(ctx: dict[str, Any]) -> dict[str, Any]:
    ref = _reference(ctx["settings"])
    if ref is None:
        return failed(REFERENCE_FAILURE)
    r = ctx["results"].get(LOGINS) or {"ok": False, "error": "조회하지 않음"}
    if not r["ok"]:
        return failed(r["error"])
    rows: list[list[Any]] = []
    excepted = 0
    for h in r["hits"]:
        target, source = str(h.get("host_name") or ""), str(h.get("source_address") or "").strip()
        if _normal_name(source, ref)[0] or _managed_host(source, ctx, ref):
            continue
        if _is_excluded(source, ref):
            excepted += 1
            continue
        rows.append(
            [
                source or "(접속 위치 없음)",
                target,
                pii_cell(ref["pii"], target),
                str(h.get("user_name") or ""),
                to_int(h.get("logins")),
                _local(h.get("first_us"), ctx),
                _local(h.get("last_us"), ctx),
            ]
        )
    rows.sort(key=lambda x: (x[0], x[1], x[3]))
    summary = _with_exceptions(
        f"허용된 접속 위치(IP) 목록 밖 로그인 {len(rows)}묶음(접속 위치·대상 호스트·계정별)", excepted
    )
    return _verdict(rows, ctx, summary, UNAUTHORIZED_COLUMNS, UNAUTHORIZED_METHOD, UNAUTHORIZED_CRITERION)


def judge_multi_source(ctx: dict[str, Any]) -> dict[str, Any]:
    ref = _reference(ctx["settings"])
    if ref is None:
        return failed(REFERENCE_FAILURE)
    r = ctx["results"].get(LOGIN_MINUTES) or {"ok": False, "error": "조회하지 않음"}
    if not r["ok"]:
        return failed(r["error"])
    sources = ctx["settings"].get("sources") or {}
    window = to_int(sources.get("window_seconds")) or 120
    min_sources = to_int(sources.get("min_sources")) or 2
    accounts: dict[str, list[dict[str, Any]]] = {}
    for h in r["hits"]:
        first = to_int(h.get("first_us"))
        accounts.setdefault(str(h.get("user_name") or ""), []).append(
            {
                "source": str(_ip(h.get("source_address")) or str(h.get("source_address") or "").strip()),
                "first": first,
                "last": max(first, to_int(h.get("last_us"))),
                "logins": to_int(h.get("logins")) or 1,
            }
        )
    rows: list[list[Any]] = []
    for user in sorted(accounts):
        buckets = sorted(accounts[user], key=lambda x: (x["first"], x["last"], x["source"]))
        for hit in _hits_of_account(buckets, window * 1000000, min_sources):
            srcs = sorted({b["source"] for b in hit["buckets"]})
            rows.append(
                [
                    user,
                    _local(hit["start"], ctx),
                    _local(hit["end"], ctx),
                    ", ".join(_label(s, ctx, ref) for s in srcs),
                    sum(b["logins"] for b in hit["buckets"]),
                ]
            )
    criterion = f"같은 계정이 {window}초 안(경계 포함)에 접속 위치 {min_sources}곳 이상에서 로그인 성공하면 확인 필요"
    summary = f"해당 {len(rows)}건(계정 {len({x[0] for x in rows})}개)"
    return _verdict(rows, ctx, summary, COLUMNS, METHOD, criterion)


def managed_addresses(hosts: list[str], hostvars: Any, assets: dict[str, list[str]] | None = None) -> dict[str, str]:
    """관리 호스트 주소 대응 ``{주소: 관리번호}``. 호스트에는 접속하지 않고 값만 읽는다.

    ``hosts``는 대상 이름, ``hostvars``는 인벤토리 변수(``ip``·``ansible_host``), ``assets``는 OpenBao Endpoint 문서의 주소
    ``{관리번호: [주소, ...]}``다. IP가 아닌 값(이름)과 루프백은 버린다. 여러 호스트에 걸친 주소(도커 브리지·VIP)는 어느 호스트에서
    왔는지 말할 수 없어 뺀다. 그런 주소가 관리 호스트이면 기준 목록 문서의 ``internal_addresses``에 둔다.
    """
    owners: dict[str, set[str]] = {}
    for host in hosts:
        values = [(hostvars.get(host) or {}).get(k) for k in ("ip", "ansible_host")] + list(
            (assets or {}).get(host) or []
        )
        for value in values:
            ip = _ip(value)
            if ip is not None and not ip.is_loopback and not ip.is_unspecified:
                owners.setdefault(str(ip), set()).add(str(host))
    return {addr: next(iter(names)) for addr, names in owners.items() if len(names) == 1}


JUDGES = {RELOGIN: judge_relogin, UNAUTHORIZED: judge_unauthorized, MULTI: judge_multi_source}
