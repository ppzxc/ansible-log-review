"""미룬 실패(deferred failure) — 설정이 있는 백엔드(S3·메일·알림)의 실패를 실행 끝으로 미룬다. 순수 Python.

백엔드 단계는 실패해도 멈추지 않고 실패를 ``log_review_deferred_failures``(localhost 사실, ``[{stage, reason}]``)에
더한다. deliver 롤의 마지막 태스크(DLV-001)가 목록 전체를 한 번에 보고 실행을 실패로 끝낸다.
reason에는 시크릿·주소를 넣지 않는다(파일 이름, 설정 키·환경 변수 이름, 상태 코드만).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TypedDict


class DeferredFailure(TypedDict):
    stage: str
    reason: str


def defer_failure(failures: Iterable[Mapping[str, object]] | None, stage: str, reason: str) -> list[DeferredFailure]:
    """``failures``에 실패 하나를 더한 새 목록(입력은 바꾸지 않는다)."""
    if not str(stage or "").strip():
        raise ValueError("deferred failure needs a stage")
    if not str(reason or "").strip():
        raise ValueError("deferred failure needs a reason")
    out: list[DeferredFailure] = [{"stage": str(f["stage"]), "reason": str(f["reason"])} for f in failures or []]
    out.append({"stage": str(stage).strip(), "reason": str(reason).strip()})
    return out


def deferred_failure_message(failures: Iterable[Mapping[str, object]] | None, output_dir: str) -> str:
    """판정 메시지. 실패가 없으면 ''."""
    items = list(failures or [])
    if not items:
        return ""
    lines = "; ".join(f"[{f['stage']}] {f['reason']}" for f in items)
    return f"설정된 백엔드 단계 {len(items)}건 실패 — 결과는 러너 {output_dir}에 그대로 있다. {lines}"
