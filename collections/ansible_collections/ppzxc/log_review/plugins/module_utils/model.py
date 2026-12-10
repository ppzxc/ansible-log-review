"""Log Review Report 보고서 모델: 머리·1부(19)·2부(9)·3부(6)·4부(6).

판정은 모두 ``queries.JUDGE_MODULES``의 ``JUDGES = {항목 key: 함수}``에 있다. 판정 함수는 ``judge(ctx)``이고
``items.result(...)``로 만든 dict를 돌려준다. ``ctx``: ``period``, ``results``({조회 이름: {'ok', 'hits', 'error'}}),
``settings``(기준 설정), ``collection_gap``(3부 수집 공백 이름 집합, 1부가 공백과 연결할 때 쓴다).
판정 함수가 없는 항목은 '점검 불가(미구현)'이고, 판정이 예외를 던지면 그 항목만 '조회 실패(판정 오류)'다(보고서는 나온다).
최종 판정·소견·조치 칸은 언제나 비어 있다(사람이 쓴다).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.common import REPORT_TIMEZONE, local_iso
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    FAILED,
    FOOTNOTES,
    PART1,
    PART2,
    PART3,
    PART4,
    PARTIAL,
    REFS,
    STATUS_LABELS,
    STATUS_MEANINGS,
    STATUSES,
    UNAVAILABLE,
    VERDICT_CHECK,
    ItemDef,
    result,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import registry

SCHEMA_VERSION = 1
# 서명란 직책 기본값(점검자 → 정보보호관리자 → 정보보호책임자). ``log_review_signoff_roles``로 덮어쓴다.
DEFAULT_SIGNOFF_ROLES = ("점검자", "정보보호관리자", "정보보호책임자(CISO)")
# 첫 장이 A4 한 장을 넘지 않게 하는 상한(weasyprint로 가장 나쁜 경우를 쟀다). 넘는 확인 필요 항목은 "외 N건은 본문을 본다"로 줄인다.
ATTENTION_ROWS = 5
SUMMARY_CHARS = 80
TITLE = "Log Review Report (로그·보안정책 검토 결과)"

PREVIOUS_SIGNED = "part3.previous_signed_copy"
JUDGES: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = registry("JUDGES")
# 다른 모듈이 판정한 항목에 표를 덧붙이는 모듈의 ``EXTENDS = {항목 key: 함수(ctx, 판정 결과) -> 판정 결과}``(장비 관리자 로그인 등).
EXTENDS: dict[str, Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]] = registry("EXTENDS")


def _status_label(status: str, reason: str) -> str:
    label = STATUS_LABELS.get(status, status)
    if status in (PARTIAL, UNAVAILABLE, FAILED) and reason:
        return f"{label}({reason})"
    return label


def _evaluate(definition: ItemDef, part: int, ctx: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    judge = JUDGES.get(definition.key)
    if judge is None:
        res = result(definition.default_status, reason=definition.default_reason)
    else:
        try:
            res = judge(ctx)
        except Exception as exc:  # 한 항목의 판정 오류가 보고서 전체를 막지 않는다
            errors.append(f"{definition.key}: {type(exc).__name__}")
            res = result(FAILED, reason=f"판정 오류 {type(exc).__name__}")
    extend = EXTENDS.get(definition.key)
    if extend is not None:  # 판정 오류와 같게 다룬다: 그 항목만 조회 실패
        try:
            res = extend(ctx, res)
        except Exception as exc:
            errors.append(f"{definition.key}: {type(exc).__name__}")
            res = result(FAILED, reason=f"판정 오류 {type(exc).__name__}")
    if res["status"] not in STATUS_LABELS:
        errors.append(f"{definition.key}: 알 수 없는 상태 {res['status']!r}")
        res = result(FAILED, reason="판정 오류(상태 값)")
    item: dict[str, Any] = {
        "part": part,
        "no": definition.no,
        "key": definition.key,
        "title": definition.title,
        "method": definition.method,
        "criterion": definition.criterion,
        "status_label": _status_label(res["status"], res["reason"]),
        # 사람이 쓰는 칸. 모델은 언제나 비워 둔다.
        "final_verdict": "",
        "remarks": "",
        "action": "",
        # 덧붙인 판정 몫(EXTENDS)의 소제목별 표. 없으면 빈 목록.
        "sections": [],
    }
    item.update((k, v) for k, v in res.items() if k not in ("method", "criterion"))
    for key in ("method", "criterion"):  # 판정이 이번에 쓴 방법·기준(임곗값)을 주면 표 문구 대신 찍힌다
        if res.get(key):
            item[key] = res[key]
    return item


def signoff_roles(raw: Any) -> list[str]:
    """``log_review_signoff_roles``: 비어 있지 않은 문자열 1~3개. 값이 없으면(None) 기본값."""
    if raw is None:
        return list(DEFAULT_SIGNOFF_ROLES)
    if (
        not isinstance(raw, list | tuple)
        or not 1 <= len(raw) <= 3
        or not all(isinstance(r, str) and r.strip() for r in raw)
    ):
        raise ValueError("log_review_signoff_roles는 비어 있지 않은 문자열 1~3개의 목록이어야 한다")
    return list(raw)


def build_model(results: dict[str, Any] | None, meta: dict[str, Any] | None) -> dict[str, Any]:
    """보고서 모델.

    ``results``: ``normalize_results``의 출력. ``meta``: ``run_id``, ``run_kind``, ``started_at``·``generated_at``(UTC ISO),
    ``timezone``, ``period``, ``settings``(기준 설정: ``collection_targets`` ``{'hosts': [...], 'devices': [...]}`` 등).
    """
    meta = meta or {}
    tz_name = meta.get("timezone") or REPORT_TIMEZONE
    period = meta.get("period") or review_period(str(meta.get("started_at") or ""), tz_name)
    settings = meta.get("settings") or {}
    ctx: dict[str, Any] = {"period": period, "results": results or {}, "settings": settings, "collection_gap": set()}
    errors: list[str] = []
    # 3부를 먼저 계산한다: 1부 판정이 수집 공백 호스트를 연결해 '이상 없음'으로 단정하지 않게 한다.
    part3 = [_evaluate(d, 3, ctx, errors) for d in PART3]
    part1 = [_evaluate(d, 1, ctx, errors) for d in PART1]
    part2 = [_evaluate(d, 2, ctx, errors) for d in PART2]
    part4 = [_evaluate(d, 4, ctx, errors) for d in PART4]
    counts = dict.fromkeys(STATUSES, 0)
    for item in part1 + part2 + part3 + part4:
        counts[item["status"]] += 1
    targets = settings.get("collection_targets") or {}
    numbers: dict[str, int] = {}  # 각주 키 → 번호(보고서에서 처음 쓰인 순서)

    def number(keys: list[str]) -> list[int]:
        return [numbers.setdefault(k, len(numbers) + 1) for k in keys]

    source_refs = number(["readonly"])
    for item in part1 + part2 + part3 + part4:
        item["refs"] = number(REFS.get(item["key"], []))
    footnotes = [{"n": n, "text": FOOTNOTES[k]} for k, n in sorted(numbers.items(), key=lambda kv: kv[1])]
    roles = signoff_roles(meta.get("signoff_roles"))
    hosts, devices = len(targets.get("hosts") or []), len(targets.get("devices") or [])
    return {
        "schema_version": SCHEMA_VERSION,
        "title": TITLE,
        "run_id": meta.get("run_id", ""),
        "run_kind": meta.get("run_kind", ""),
        "started_at": local_iso(meta.get("started_at"), tz_name),
        "generated_at": local_iso(meta.get("generated_at"), tz_name),
        "period": period,
        "scope": f"호스트 {hosts}대 · 장비 {devices}대 (OpenObserve에 수집되는 서버·네트워크·보안 장비·서비스 로그)",
        "source": "OpenObserve(로그 저장소). 조회만 하는 계정으로 읽는다",
        "source_refs": source_refs,
        "footnotes": footnotes,
        "status_legend": [{"key": s, "label": STATUS_LABELS[s], "meaning": STATUS_MEANINGS[s]} for s in STATUSES],
        "counts": [{"key": s, "label": STATUS_LABELS[s], "count": counts[s]} for s in STATUSES],
        # 머리에 모아 찍는 판정 기준: 이번에 자동으로 판정한 항목만. 항목별 '기준' 행은 그대로 둔다.
        "criteria": [
            {"part": i["part"], "no": i["no"], "key": i["key"], "title": i["title"], "criterion": i["criterion"]}
            for i in part1 + part2 + part3 + part4
            if i["status"] in (AUTO, PARTIAL) and i["criterion"]
        ],
        # 첫 장: 대시보드(상태 카드, 확인 필요 항목, 3부 상태, 점검하지 못한 1부 항목)와 서명란이 A4 한 장에 같이 들어간다.
        "dashboard": {
            "cards": [{"key": s, "label": STATUS_LABELS[s], "count": counts[s]} for s in STATUSES],
            "attention_limit": ATTENTION_ROWS,
            "summary_limit": SUMMARY_CHARS,
            "attention": [
                {"part": i["part"], "no": i["no"], "title": i["title"], "summary": " / ".join(i["summary_lines"])}
                for i in part1 + part3 + part4
                if i["verdict"] == VERDICT_CHECK
            ],
            "part3": [
                {
                    "no": i["no"],
                    "title": i["title"],
                    "status": i["status"],
                    "status_label": i["status_label"],
                    "verdict": i["verdict"],
                }
                for i in part3
            ],
            "previous_signed": next((i["summary"] for i in part3 if i["key"] == PREVIOUS_SIGNED), ""),
            "unchecked_part1": [i["no"] for i in part1 if i["status"] in (UNAVAILABLE, FAILED)],
        },
        # 서명란은 직책만 있고 성명·서명·일자는 언제나 빈 칸이다(사람 이름을 넣지 않는다).
        "signoff": [{"role": r, "name": "", "signature": "", "date": ""} for r in roles],
        "part1": part1,
        "part2": part2,
        "part3": part3,
        "part4": part4,
        "errors": errors,
    }
