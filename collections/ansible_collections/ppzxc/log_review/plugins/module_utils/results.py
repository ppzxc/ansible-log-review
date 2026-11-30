"""OpenObserve 응답을 ``{조회 이름: {'ok', 'hits', 'error'}}``로 바꾼다(원본 host_audit_log_review_results)."""

from __future__ import annotations

from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.common import to_int


def _http_error(result: dict[str, Any]) -> str:
    status = to_int(result.get("status", -1)) if result.get("status") is not None else -1
    if status == -1:
        return "연결 불가·시간 초과"
    if status in (401, 403):
        return f"HTTP {status}(인증·권한)"
    return f"HTTP {status}"


def _fail(error: str) -> dict[str, Any]:
    return {"ok": False, "hits": [], "error": error}


def normalize_results(uri_results: Any, problem: str = "") -> dict[str, dict[str, Any]]:
    """``ansible.builtin.uri`` 반복 결과를 조회 이름별 ok/hits/error로 바꾼다.

    ``problem``이 있으면(주소·계정을 못 정함) 모든 조회가 그 사유로 실패다. 원인 문구에는 주소·계정·응답 본문을 넣지 않는다
    (상태 코드만). 결과 행 수가 요청한 ``size``에 닿으면 잘렸을 수 있어 실패로 본다(잘린 결과를 이상 없음으로 읽지 않는다).
    """
    if isinstance(uri_results, dict):
        uri_results = uri_results.get("results") or []
    out: dict[str, dict[str, Any]] = {}
    for r in uri_results or []:
        if not isinstance(r, dict):
            continue
        item = r.get("item") or {}
        name = item.get("name")
        if not name:
            continue
        if problem:
            out[name] = _fail(str(problem))
        elif r.get("skipped"):
            out[name] = _fail("조회하지 않음")
        else:
            body = r.get("json")
            if r.get("status") != 200:
                out[name] = _fail(_http_error(r))
            elif not isinstance(body, dict) or not isinstance(body.get("hits"), list):
                out[name] = _fail("응답 형식 오류")
            else:
                hits = [h for h in body["hits"] if isinstance(h, dict)]
                size = to_int(item.get("size"))
                if size and len(hits) >= size:
                    out[name] = _fail(f"결과가 조회 한도({size}행)에 닿음")
                else:
                    out[name] = {"ok": True, "hits": hits, "error": ""}
    return out
