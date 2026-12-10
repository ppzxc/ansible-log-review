"""4부 Forgejo(코드 저장소) 로그 검토 (ISMS-P 2.8.5 소스 프로그램 관리).

ISMS-P 2.8.5 기준에 따라 Forgejo(Git 서버) 로그를 점검한다.
- 41번: 미등록 사용자 저장소 접근 (clone/fetch/pull)
- 42번: 저장소 권한 변경 이력 (audit log 미지원)
- 43번: 업무시간 외 소스코드 push/merge
- 44번: 강제 push(force push) 감지 (audit log 미지원)
- 45번: 짧은 시간 과도한 push
- 46번: 저장소 삭제·이름 변경 (audit log 미지원)

엔진: `plugins/module_utils/forgejo.py`. OpenObserve `app_logs` 스트림을 조회한다.
Forgejo HTTP access log를 파싱하여 Git 이벤트를 감지한다.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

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
    PARTIAL,
    UNAVAILABLE,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
)

FORGEJO = "forgejo"
NOT_CONFIGURED = "Forgejo 그룹 비어 있음"
NO_STREAM = "로그 스트림 없음"
NO_DEVELOPERS = "등록된 개발자 목록 없음"
AUDIT_NOT_SUPPORTED = "audit log 미지원"
STREAM = "app_logs"
SERVICE = "app-forgejo"

# 과도한 push 기본 임곗값
DEFAULT_PUSH_THRESHOLD = 10
DEFAULT_PUSH_WINDOW = 10

# 타임스탬프 변환 상수 (마이크로초 → 초)
MICROSECONDS_PER_SECOND = 1_000_000

# 조회 이름
FORGEJO_ACCESSES = "forgejo_accesses"
FORGEJO_PUSHES = "forgejo_pushes"
FORGEJO_PUSH_MINUTELY = "forgejo_push_minutely"
FORGEJO_DAILY = "forgejo_daily"

# HTTP log에서 저장소 추출용 정규식 패턴
# URL: /owner/repo.git/git-upload-pack 또는 /owner/repo/git-upload-pack
REPO_PATTERN = r"/([^/]+/[^/.]+)(?:\.git)?/(?:git-upload-pack|git-receive-pack)"

QUERIES: dict[str, list[dict[str, Any]]] = {
    "part4.unauthorized_access": [
        {
            "name": FORGEJO_ACCESSES,
            "size": 50000,
            "sql": f"SELECT host_name AS instance, "
            f"regexp_matches(body, '^(\\\\S+) -(\\\\S+)- ', 'g')[2] AS user, "
            f"regexp_matches(body, '{REPO_PATTERN}', 'g')[1] AS repo, "
            f"{MINUTE} AS minute, count(*) AS count "
            f'FROM "{STREAM}" WHERE service_name = \'{SERVICE}\' '
            f"AND body LIKE '%git-upload-pack%' "
            f"GROUP BY instance, user, repo, minute",
        }
    ],
    "part4.off_hours_push": [
        {
            "name": FORGEJO_PUSHES,
            "size": 50000,
            "sql": f"SELECT host_name AS instance, "
            f"regexp_matches(body, '^(\\\\S+) -(\\\\S+)- ', 'g')[2] AS user, "
            f"regexp_matches(body, '{REPO_PATTERN}', 'g')[1] AS repo, "
            f"{HOUR} AS hour, count(*) AS count "
            f'FROM "{STREAM}" WHERE service_name = \'{SERVICE}\' '
            f"AND body LIKE '%git-receive-pack%' "
            f"GROUP BY instance, user, repo, hour",
        }
    ],
    "part4.push_burst": [
        {
            "name": FORGEJO_PUSH_MINUTELY,
            "size": 50000,
            "sql": f"SELECT host_name AS instance, "
            f"regexp_matches(body, '^(\\\\S+) -(\\\\S+)- ', 'g')[2] AS user, "
            f"{MINUTE} AS minute, count(*) AS pushes "
            f'FROM "{STREAM}" WHERE service_name = \'{SERVICE}\' '
            f"AND body LIKE '%git-receive-pack%' "
            f"GROUP BY instance, user, minute",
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


def _handle_query_error(res: dict[str, Any]) -> dict[str, Any] | None:
    """쿼리 실패 시 적절한 결과 반환. 스트림 없음은 UNAVAILABLE, 그 외는 FAILED."""
    if res["ok"]:
        return None
    error = res.get("error", "")
    if "stream" in error.lower() or "not found" in error.lower():
        return result(UNAVAILABLE, reason=NO_STREAM)
    return failed(error)


def _format_timestamp(ts: int | None) -> str:
    """마이크로초 타임스탬프를 UTC ISO 문자열로 변환."""
    if ts is None:
        return ""
    return datetime.fromtimestamp(ts / MICROSECONDS_PER_SECOND, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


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
    """41번: 미등록 사용자 저장소 접근 (clone/fetch)."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_ACCESSES)
    err = _handle_query_error(res)
    if err:
        return err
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
        # 사용자가 '-'면 인증 안 한 요청 (공개 저장소)
        if not user or user == "-":
            continue
        if repo and n > 0:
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
        ctx,
        AUTO,
        rows or not devs,
        summary,
        ["인스턴스", "저장소", "사용자", "접근 수", "비고"],
        rows,
    )


def judge_permission_change(ctx: dict[str, Any]) -> dict[str, Any]:
    """42번: 저장소 권한 변경 이력 (audit log 미지원)."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    # Forgejo audit log 미지원
    return result(
        UNAVAILABLE,
        reason=AUDIT_NOT_SUPPORTED,
        summary="Forgejo가 구조화된 audit log를 지원하지 않아 권한 변경 이력을 감지할 수 없음",
        rows=[],
    )


def judge_off_hours_push(ctx: dict[str, Any]) -> dict[str, Any]:
    """43번: 업무시간 외 소스코드 push."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_PUSHES)
    err = _handle_query_error(res)
    if err:
        return err
    cal = Calendar(ctx)
    wanted = set(instances)
    # (instance, user, repo) -> {kinds, count, stamps}
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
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
        user, repo = text(h.get("user")), text(h.get("repo"))
        if not user or user == "-":
            continue
        key = (inst, user, repo)
        e = found.setdefault(key, {"kinds": set(), "count": 0, "stamps": set()})
        e["kinds"].add(kind)
        e["count"] += n
        e["stamps"].add(f"{at[0]} {at[1]:02d}")
    rows: list[list[Any]] = [
        [inst, user, repo, kinds_label(e["kinds"]), e["count"], when(e["stamps"])]
        for (inst, user, repo), e in sorted(found.items())
    ]
    summary = f"업무시간 외 push/merge {sum(e['count'] for e in found.values())}건(저장소 {len(found)}개)"
    return _finish(
        ctx,
        cal.status(),
        rows,
        summary,
        ["인스턴스", "사용자", "저장소", "구분", "건수", "일시(KST)"],
        rows,
    )


def judge_force_push(ctx: dict[str, Any]) -> dict[str, Any]:
    """44번: 강제 push(force push) 감지 (audit log 미지원)."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    # Forgejo HTTP log에서 force push 감지 불가
    return result(
        UNAVAILABLE,
        reason=AUDIT_NOT_SUPPORTED,
        summary="Forgejo가 구조화된 audit log를 지원하지 않아 강제 push를 감지할 수 없음",
        rows=[],
    )


def judge_push_burst(ctx: dict[str, Any]) -> dict[str, Any]:
    """45번: 짧은 시간 과도한 push."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    res = query(ctx, FORGEJO_PUSH_MINUTELY)
    err = _handle_query_error(res)
    if err:
        return err
    threshold, window = _push_thresholds(ctx)
    wanted = set(instances)
    # (instance, user) -> [(minute, count), ...]
    series: dict[tuple[str, str], list[tuple[datetime, int]]] = {}
    for h in res["hits"]:
        inst = text(h.get("instance"))
        if inst not in wanted:
            continue
        user, t, n = text(h.get("user")), minute_of(h.get("minute")), to_int(h.get("pushes"))
        if not user or user == "-":
            continue
        if t is not None and n > 0:
            series.setdefault((inst, user), []).append((t, n))
    rows: list[list[Any]] = []
    for (inst, user), points in sorted(series.items()):
        worst, start = worst_window(points, window)
        if start is not None and worst >= threshold:
            total = sum(n for _t, n in points)
            rows.append([inst, user, worst, start.strftime("%Y-%m-%d %H:%M"), total])
    summary = f"push한 사용자 {len(series)}명 중 기준({window}분 {threshold}회) 이상 {len(rows)}"
    return _finish(
        ctx,
        AUTO,
        rows,
        summary,
        ["인스턴스", "사용자", f"{window}분 내 최대 push", "처음 시각(KST)", "전월 push 합계"],
        rows,
    )


def judge_repo_deletion(ctx: dict[str, Any]) -> dict[str, Any]:
    """46번: 저장소 삭제·이름 변경 (audit log 미지원)."""
    instances = _instances(ctx)
    if not instances:
        return result(UNAVAILABLE, reason=NOT_CONFIGURED)
    # Forgejo HTTP log에서 저장소 삭제/이름 변경 감지 불가
    return result(
        UNAVAILABLE,
        reason=AUDIT_NOT_SUPPORTED,
        summary="Forgejo가 구조화된 audit log를 지원하지 않아 저장소 삭제·이름 변경을 감지할 수 없음",
        rows=[],
    )


JUDGES: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "part4.unauthorized_access": judge_unauthorized_access,
    "part4.permission_change": judge_permission_change,
    "part4.off_hours_push": judge_off_hours_push,
    "part4.force_push": judge_force_push,
    "part4.push_burst": judge_push_burst,
    "part4.repo_deletion": judge_repo_deletion,
}
