"""실행 요약(run.json)과 메일 문서. 순수 Python(표준 라이브러리만).

실행 요약은 보관본의 일부다: 재발송은 이것과 보관된 보고서만으로 처음과 같은 메일을 다시 만든다(보고서를 다시 만들지 않는다).
메일 문서에는 실행 ID·기간·보고서 SHA-256·항목 상태 집계만 넣는다(받는 사람·계정·출발지 없음).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

SCHEMA_VERSION = 1
STATE_OK = "ok"
STATE_REPORT_FAILED = "report_failed"
RUN_KIND_LABELS = {"scheduled": "정기", "on_demand": "수시"}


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
    return {
        "subject": f"[로그 점검] {kind} Log Review Report {summary.get('period', '')} — {state}",
        "run_id": summary["run_id"],
        "run_kind": summary["run_kind"],
        "period": summary.get("period", ""),
        "counts": list(summary.get("counts") or []),
        "report": dict(report) if report else None,
        "problem": str(summary.get("problem") or ""),
        "attach": report is not None,
        "archive": archive,
    }
