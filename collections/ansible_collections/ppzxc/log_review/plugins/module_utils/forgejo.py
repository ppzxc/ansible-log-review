"""4부 Forgejo(코드 저장소) 로그 검토 (ISMS-P 2.8.5 소스 프로그램 관리).

ISMS-P 2.8.5 기준에 따라 Forgejo(Git 서버) 로그를 점검한다.
- 41번: 미등록 사용자 저장소 접근 (clone/fetch/pull)
- 42번: 저장소 권한 변경 이력
- 43번: 업무시간 외 소스코드 push/merge
- 44번: 강제 push(force push) 감지
- 45번: 짧은 시간 과도한 push
- 46번: 저장소 삭제·이름 변경

엔진: `plugins/module_utils/forgejo.py`. OpenObserve `forgejo_logs` 스트림을 조회한다.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils import collection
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
    UNAVAILABLE,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
    split_summary,
)

FORGEJO = "forgejo"
NOT_CONFIGURED = "Forgejo 그룹 비어 있음"
NO_STREAM = "로그 스트림 없음"
NO_DEVELOPERS = "등록된 개발자 목록 없음"
STREAM = "forgejo_logs"

# 과도한 push 기본 임곗값
DEFAULT_PUSH_THRESHOLD = 10
DEFAULT_PUSH_WINDOW = 10

# 조회 이름
FORGEJO_ACCESSES = "forgejo_accesses"
FORGEJO_PERMISSIONS = "forgejo_permissions"
FORGEJO_PUSHES = "forgejo_pushes"
FORGEJO_FORCE_PUSHES = "forgejo_force_pushes"
FORGEJO_PUSH_MINUTELY = "forgejo_push_minutely"
FORGEJO_REPO_CHANGES = "forgejo_repo_changes"
FORGEJO_DAILY = "forgejo_daily"

_COLLECTION = {FORGEJO: FORGEJO_DAILY}

QUERIES: dict[str, list[dict[str, Any]]] = {
    "part4.unauthorized_access": [
        {
            "name": FORGEJO_ACCESSES,
            "size": 50000,
            "sql": f'SELECT host_name AS instance, user_name AS user, repo_name AS repo, '
            f'{MINUTE} AS minute, count(*) AS count '
            f'FROM "{STREAM}" WHERE event_name IN ("git.clone", "git.fetch", "git.pull") '
            f'GROUP BY instance, user, repo, minute',
        }
    ],
    "part4.permission_change": [
        {
            "name": FORGEJO_PERMISSIONS,
            "size": 20000,
            "sql": f'SELECT host_name AS instance, user_name AS actor, repo_name AS repo, '
            f'body, {MINUTE} AS minute '
            f'FROM "{STREAM}" WHERE event_name IN ("repo.add_collaborator", "repo.remove_collaborator", '
            f'"repo.change_collaborator_access") '
            f'ORDER BY _timestamp',
        }
    ],
    "part4.off_hours_push": [
        {
            "name": FORGEJO_PUSHES,
            "size": 50000,
            "sql": f'SELECT host_name AS instance, user_name AS user, repo_name AS repo, '
            f'ref_name AS branch, {HOUR} AS hour, count(*) AS count '
            f'FROM "{STREAM}" WHERE event_name = "git.push" '
            f'GROUP BY instance, user, repo, branch, hour',
        }
    ],
    "part4.force_push": [
        {
            "name": FORGEJO_FORCE_PUSHES,
            "size": 20000,
            "sql": f'SELECT host_name AS instance, user_name AS user, repo_name AS repo, '
            f'ref_name AS branch, old_commit, new_commit, _timestamp '
            f'FROM "{STREAM}" WHERE event_name = "git.push" AND forced = true '
            f'ORDER BY _timestamp',
        }
    ],
    "part4.push_burst": [
        {
            "name": FORGEJO_PUSH_MINUTELY,
            "size": 50000,
            "sql": f'SELECT host_name AS instance, user_name AS user, '
            f'{MINUTE} AS minute, count(*) AS pushes '
            f'FROM "{STREAM}" WHERE event_name = "git.push" '
            f'GROUP BY instance, user, minute',
        }
    ],
    "part4.repo_deletion": [
        {
            "name": FORGEJO_REPO_CHANGES,
            "size": 10000,
            "sql": f'SELECT host_name AS instance, user_name AS actor, repo_name AS repo, '
            f'event_name, _timestamp '
            f'FROM "{STREAM}" WHERE event_name IN ("repo.delete", "repo.rename") '
            f'ORDER BY _timestamp',
        }
    ],
    "part3.collection_gap": [
        {
            "name": FORGEJO_DAILY,
            "size": 10000,
            "sql": f'SELECT host_name AS name, '
            f"date_format(_timestamp, '%Y-%m-%d', '{{offset}}') AS day, count(*) AS records "
            f'FROM "{STREAM}" GROUP BY name, day',
        }
    ],
}


def _instances(ctx: dict[str, Any]) -> list[str]:
    """Forgejo 인스턴스 목록(인벤토리 그룹 log_review_forgejo)."""
    cfg = ctx["settings"].get("forgejo") or {}
    return [text(i) for i in (cfg.get("instances") or []) if text(i)]


def _developers(ctx: dict[str, Any]) -> dict[str, set[str]]:
    """저장소별 등록된 개발자 목록({repo: {user, ...}})."""
    out: dict[str, set[str]] = {}
    value = (ctx["settings"].get("forgejo") or {}).get("developers")
    for entry in value if isinstance(value, list) else []:
        if isinstance(entry, dict) and text(entry.get("repo")) and isinstance(entry.get("users"), list):
            out.setdefault(text(entry["repo"]), set()).update(text(u) for u in entry["users"] if text(u))
    return out


def _push_thresholds(ctx: dict[str, Any]) -> tuple[int, int]:
    """과도한 push 임곗값(threshold, window_minutes)."""
    cfg = ctx["settings"].get("forgejo") or {}
    return (
        to_int(cfg.get("push_threshold")) or DEFAULT_PUSH_THRESHOLD,
        to_int(cfg.get("push_window_minutes")) or DEFAULT_PUSH_WINDOW,
    )


def _finish(
    ctx: dict[str, Any],
    status: str,
    findings: Any,
    summary: str,
    columns: list[str],
    rows: list[list[Any]],
    gap_instances: list[str] | None = None,
) -> dict[str, Any]:
    """수집 공백 인스턴스와 결과를 알 수 없는 이벤트가 있으면 '이상 없음'으로 단정하지 않는다."""
    if gap_instances is None:
        gap_instances = sorted(set(_instances(ctx)) & set(ctx["collection_gap"]))
    parts = [summary]
    if gap_instances:
        parts.append(f"{gap_label(gap_instances, '인스턴스')}는 그 날짜를 점검하지 못함")
    collected = ctx["results"].get(FORGEJO_DAILY) or {}
    blind = not collected.get("ok")
    if blind:
        parts.append(f"로그가 없는 날을 확인하지 못함({collected.get('error') or '조회하지 않음'})")
    if status == AUTO and (gap_instances or blind):
        status = PARTIAL
    verdict = VERDICT_CHECK if (findings or gap_instances or blind) else VERDICT_OK
    rows = cap_rows(rows, parts)
    note = FINDING_NOTE if findings else (GAP_NOTE if (gap_instances or blind) else "")
    return result(
        status,
        verdict,
        summary=" · ".join(p for p in parts if p),
        columns=columns,
        rows=rows,
        verdict_note=note if verdict == VERDICT_CHECK else "",
    )


def judge_unauthorized_access(ctx: dict[str, Any]) -> dict[str, Any]:
    """41번: 미등록 사용자 저장소 접근."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_ACCESSES)
    if not res["ok"]:
        if "stream" in res.get("error", "").lower() or "not found" in res.get("error", "").lower():
            return result(UNAVAILABLE, reason=NO_STREAM)
        return failed(res["error"])
    devs = _developers(ctx)
    wanted = set(instances)
    # (instance, user, repo) -> count
    access_counts: dict[tuple[str, str, str], int] = {}
    for h in res["hits"]:
        inst = text(h.get("instance"))
        if inst not in wanted:
            continue
        user, repo = text(h.get("user")), text(h.get("repo"))
        n = to_int(h.get("count"))
        if user and repo and n > 0:
            access_counts[(inst, user, repo)] = access_counts.get((inst, user, repo), 0) + n
    rows: list[list[Any]] = []
    no_list_repos: set[str] = set()
    for (inst, user, repo), n in sorted(access_counts.items()):
        allowed = devs.get(repo)
        if allowed is None:
            rows.append([inst, repo, user, n, NO_DEVELOPERS])
            no_list_repos.add(repo)
        elif user not in allowed:
            rows.append([inst, repo, user, n, ""])
    summary = f"저장소 접근 {len(access_counts)}묶음 중 등록된 개발자 밖 {len(rows)}"
    if not devs:
        summary += f" · {NO_DEVELOPERS}(전체)"
    return _finish(
        ctx, AUTO, rows or not devs, summary,
        ["인스턴스", "저장소", "사용자", "접근 수", "비고"], rows,
    )


def judge_permission_change(ctx: dict[str, Any]) -> dict[str, Any]:
    """42번: 저장소 권한 변경 이력."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_PERMISSIONS)
    if not res["ok"]:
        if "stream" in res.get("error", "").lower() or "not found" in res.get("error", "").lower():
            return result(UNAVAILABLE, reason=NO_STREAM)
        return failed(res["error"])
    wanted = set(instances)
    rows: list[list[Any]] = []
    for h in res["hits"]:
        inst = text(h.get("instance"))
        if inst not in wanted:
            continue
        actor, repo, event = text(h.get("actor")), text(h.get("repo")), text(h.get("body"))
        minute = text(h.get("minute"))
        if actor and repo:
            # event_name에서 권한 종류 추론
            rows.append([inst, repo, actor, minute, event[:100] if event else ""])
    summary = f"저장소 권한 변경 {len(rows)}건"
    return _finish(
        ctx, AUTO, rows, summary,
        ["인스턴스", "저장소", "변경자", "일시(KST)", "상세"], rows,
    )


def judge_off_hours_push(ctx: dict[str, Any]) -> dict[str, Any]:
    """43번: 업무시간 외 소스코드 push/merge."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_PUSHES)
    if not res["ok"]:
        if "stream" in res.get("error", "").lower() or "not found" in res.get("error", "").lower():
            return result(UNAVAILABLE, reason=NO_STREAM)
        return failed(res["error"])
    cal = Calendar(ctx)
    wanted = set(instances)
    # (instance, user, repo, branch) -> {kinds, count, stamps}
    found: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for h in res["hits"]:
        inst = text(h.get("instance"))
        if inst not in wanted:
            continue
        at = hour_of(h.get("hour"))
        n = to_int(h.get("count"))
        if not at or n <= 0:
            continue
        kind = cal.kind(*at)
        if not kind:
            continue
        user, repo, branch = text(h.get("user")), text(h.get("repo")), text(h.get("branch"))
        key = (inst, user, repo, branch)
        e = found.setdefault(key, {"kinds": set(), "count": 0, "stamps": set()})
        e["kinds"].add(kind)
        e["count"] += n
        e["stamps"].add(f"{at[0]} {at[1]:02d}")
    rows: list[list[Any]] = [
        [inst, user, repo, branch, kinds_label(e["kinds"]), e["count"], when(e["stamps"])]
        for (inst, user, repo, branch), e in sorted(found.items())
    ]
    summary = f"업무시간 외 push/merge {sum(e['count'] for e in found.values())}건(저장소·브랜치 {len(found)}개)"
    return _finish(
        ctx, cal.status(), rows, summary,
        ["인스턴스", "저장소", "브랜치", "사용자", "구분", "건수", "일시(KST)"], rows,
    )


def judge_force_push(ctx: dict[str, Any]) -> dict[str, Any]:
    """44번: 강제 push(force push) 감지."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_FORCE_PUSHES)
    if not res["ok"]:
        if "stream" in res.get("error", "").lower() or "not found" in res.get("error", "").lower():
            return result(UNAVAILABLE, reason=NO_STREAM)
        return failed(res["error"])
    wanted = set(instances)
    rows: list[list[Any]] = []
    for h in res["hits"]:
        inst = text(h.get("instance"))
        if inst not in wanted:
            continue
        user, repo, branch = text(h.get("user")), text(h.get("repo")), text(h.get("ref_name", ""))
        old_commit = text(h.get("old_commit", ""))[:8]
        new_commit = text(h.get("new_commit", ""))[:8]
        ts = to_int(h.get("_timestamp"))
        from datetime import datetime, timezone
        dt = datetime.fromtimestamp(ts / 1_000_000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if ts else ""
        if user and repo:
            rows.append([inst, repo, branch, user, old_commit, new_commit, dt])
    summary = f"강제 push {len(rows)}건(기존 이력 덮어쓰기 위험)"
    return _finish(
        ctx, AUTO, rows, summary,
        ["인스턴스", "저장소", "브랜치", "사용자", "이전 커밋", "새 커밋", "일시"], rows,
    )


def judge_push_burst(ctx: dict[str, Any]) -> dict[str, Any]:
    """45번: 짧은 시간 과도한 push."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_PUSH_MINUTELY)
    if not res["ok"]:
        if "stream" in res.get("error", "").lower() or "not found" in res.get("error", "").lower():
            return result(UNAVAILABLE, reason=NO_STREAM)
        return failed(res["error"])
    threshold, window = _push_thresholds(ctx)
    wanted = set(instances)
    # (instance, user) -> [(minute, count), ...]
    series: dict[tuple[str, str], list[tuple[datetime, int]]] = {}
    for h in res["hits"]:
        inst = text(h.get("instance"))
        if inst not in wanted:
            continue
        user, t, n = text(h.get("user")), minute_of(h.get("minute")), to_int(h.get("pushes"))
        if user and t is not None and n > 0:
            series.setdefault((inst, user), []).append((t, n))
    rows: list[list[Any]] = []
    for (inst, user), points in sorted(series.items()):
        worst, start = worst_window(points, window)
        if start is not None and worst >= threshold:
            total = sum(n for _t, n in points)
            rows.append([inst, user, worst, start.strftime("%Y-%m-%d %H:%M"), total])
    summary = f"push한 사용자 {len(series)}명 중 기준({window}분 {threshold}회) 이상 {len(rows)}"
    return _finish(
        ctx, AUTO, rows, summary,
        ["인스턴스", "사용자", f"{window}분 내 최대 push", "처음 시각(KST)", "전월 push 합계"], rows,
    )


def judge_repo_deletion(ctx: dict[str, Any]) -> dict[str, Any]:
    """46번: 저장소 삭제·이름 변경."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_REPO_CHANGES)
    if not res["ok"]:
        if "stream" in res.get("error", "").lower() or "not found" in res.get("error", "").lower():
            return result(UNAVAILABLE, reason=NO_STREAM)
        return failed(res["error"])
    wanted = set(instances)
    rows: list[list[Any]] = []
    deletions = 0
    for h in res["hits"]:
        inst = text(h.get("instance"))
        if inst not in wanted:
            continue
        actor, repo, event = text(h.get("actor")), text(h.get("repo")), text(h.get("event_name"))
        ts = to_int(h.get("_timestamp"))
        from datetime import datetime, timezone
        dt = datetime.fromtimestamp(ts / 1_000_000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if ts else ""
        if actor and repo:
            event_label = "삭제" if "delete" in event else "이름 변경"
            rows.append([inst, repo, actor, event_label, dt])
            if "delete" in event:
                deletions += 1
    summary = f"저장소 삭제 {deletions}건, 이름 변경 {len(rows) - deletions}건"
    return _finish(
        ctx, AUTO, rows, summary,
        ["인스턴스", "저장소", "실행자", "종류", "일시"], rows,
    )


JUDGES: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "part4.unauthorized_access": judge_unauthorized_access,
    "part4.permission_change": judge_permission_change,
    "part4.off_hours_push": judge_off_hours_push,
    "part4.force_push": judge_force_push,
    "part4.push_burst": judge_push_burst,
    "part4.repo_deletion": judge_repo_deletion,
}
