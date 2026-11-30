"""실행 요약(run.json)과 메일 문서. 순수 Python(표준 라이브러리만).

실행 요약은 보관본의 일부다: 재발송은 이것과 보관된 보고서만으로 처음과 같은 메일을 다시 만든다(보고서를 다시 만들지 않는다).
메일 문서에는 실행 ID·기간·보고서 SHA-256·항목 상태 집계와 대시보드(확인 필요 항목 이름, 3부 상태, 점검하지 못한 1부 번호)만 넣는다.
항목 요약문은 계정·출발지가 들어갈 수 있어 싣지 않는다(받는 사람·계정·출발지 없음).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SCHEMA_VERSION = 1
STATE_OK = "ok"
STATE_REPORT_FAILED = "report_failed"
RUN_KIND_LABELS = {"scheduled": "정기", "on_demand": "수시"}


def _dashboard(model: Mapping[str, Any]) -> dict[str, Any]:
    """보고서 모델의 첫 장 대시보드에서 메일에 실어도 되는 값(이름·번호·상태)만 고른다."""
    board = model.get("dashboard") or {}
    return {
        "attention_limit": int(board.get("attention_limit") or 0),
        "attention": [{"part": a["part"], "no": a["no"], "title": a["title"]} for a in board.get("attention") or []],
        "part3": [
            {"no": i["no"], "title": i["title"], "status": i["status"], "status_label": i["status_label"]}
            for i in board.get("part3") or []
        ],
        "unchecked_part1": list(board.get("unchecked_part1") or []),
    }


def run_summary(
    model: Mapping[str, Any] | None, run: Mapping[str, Any], report: Mapping[str, Any] | None, problem: str
) -> dict[str, Any]:
    """실행 요약. ``report``는 {file_name, sha256, size}, 보고서를 못 만들었으면 None과 사유(``problem``)."""
    ok = model is not None and report is not None and not problem
    model = model or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": str(run["run_id"]),
        "run_kind": str(run["run_kind"]),
        "started_at": str(run["started_at"]),
        "period": (model.get("period") or {}).get("label", ""),
        "counts": [{"key": c["key"], "label": c["label"], "count": c["count"]} for c in model.get("counts") or []],
        "dashboard": _dashboard(model),
        "report": (
            {
                "file_name": str(report["file_name"]),
                "sha256": str(report["sha256"]).lower(),
                "size": int(report["size"]),
            }
            if ok and report
            else None
        ),
        "problem": "" if ok else str(problem or "보고서 없음"),
        "state": STATE_OK if ok else STATE_REPORT_FAILED,
    }


def report_matches(summary: Mapping[str, Any], sha256: str) -> bool:
    """보관된 보고서의 SHA-256이 요약에 기록된 값과 같은가. 기록이 없으면 거짓."""
    recorded = str((summary.get("report") or {}).get("sha256") or "").lower()
    return bool(recorded) and recorded == str(sha256).lower()


def mail_document(summary: Mapping[str, Any], archive: str) -> dict[str, Any]:
    """요약 → 메일 문서(제목·본문 값·첨부 여부). 같은 요약이면 언제나 같은 문서다(재발송)."""
    report = summary.get("report") or None
    kind = RUN_KIND_LABELS.get(str(summary.get("run_kind")), str(summary.get("run_kind")))
    check = sum(int(c["count"]) for c in summary.get("counts") or [] if c.get("key") == "failed")
    state = "작성 실패" if report is None else f"조회 실패 {check}건"
    # 보관본이 대시보드 도입 전의 것이어도(재발송) 빈 대시보드로 같은 메일을 만든다.
    board = summary.get("dashboard") or {}
    attention = list(board.get("attention") or [])
    limit = int(board.get("attention_limit") or len(attention))
    return {
        "subject": f"[로그 점검] {kind} Log Review Report {summary.get('period', '')} — {state}",
        "run_id": summary["run_id"],
        "run_kind": summary["run_kind"],
        "period": summary.get("period", ""),
        "counts": list(summary.get("counts") or []),
        "dashboard": {
            "attention": attention[:limit],
            "attention_more": max(len(attention) - limit, 0),
            "part3": list(board.get("part3") or []),
            "unchecked_part1": list(board.get("unchecked_part1") or []),
        },
        "report": dict(report) if report else None,
        "problem": str(summary.get("problem") or ""),
        "attach": report is not None,
        "archive": archive,
    }
