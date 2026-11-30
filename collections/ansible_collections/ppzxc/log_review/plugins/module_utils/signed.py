"""서명본: 전월 서명본 확인(3부 6번)과 등록 검증(원본 host_audit_log_review_signed). 표준 라이브러리만 쓴다.

서명 스캔본(PDF)은 보고서를 만든 실행의 보관 경로 ``<YYYY-MM>/<run_id>/signed/``에 올린다(같은 잠금 버킷).
- ``signed/log-review-<run_id>-signed.pdf``: 서명본 그대로(바이트를 바꾸지 않는다).
- ``signed/registration.json``: 등록 기록(SHA-256·크기·등록 일시). **등록 완료 표시**이고 다음 달 보고서가 이것만 읽는다.

전월 서명본은 직전 정기 실행(수시 실행·이번 실행 이후는 제외)의 ``signed/registration.json``이다. 네트워크는 태스크가 한다.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils import s3
from ansible_collections.ppzxc.log_review.plugins.module_utils.common import REPORT_TIMEZONE, local_iso, parse_stamp
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    VERDICT_CHECK,
    VERDICT_OK,
    failed,
    result,
    unavailable,
)

ITEM = "part3.previous_signed_copy"
SETTING = "previous_signed_copy"
RECORD_NAME = "registration.json"
FIRST_RUN = "기준 없음(첫 정기 실행)"

METHOD = "직전 정기 실행(포인터로 고름)의 보관 경로 signed/registration.json(서명본 등록 기록)을 읽어 등록 일시와 SHA-256을 적는다"
CRITERION = '직전 정기 실행의 서명본이 등록돼 있으면 "있음", 없으면 "없음"(확인 필요)'
COLUMNS = ["직전 정기 실행", "시작", "서명본", "등록 일시", "SHA-256", "크기(바이트)"]
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _tz_label(tz_name: str | None) -> str:
    return "KST" if (tz_name or REPORT_TIMEZONE) == REPORT_TIMEZONE else str(tz_name)


def _status_text(what: str, status: Any) -> str:
    try:
        code = int(status)
    except (TypeError, ValueError):
        code = -1
    return f"{what} 연결 불가·시간 초과" if code == -1 else f"{what} HTTP {code}"


def _json(response: Mapping[str, Any] | None) -> dict[str, Any] | None:
    try:
        doc = json.loads((response or {}).get("content") or "")
    except (TypeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def keys(run: Mapping[str, Any], tz_name: str | None = REPORT_TIMEZONE) -> dict[str, str]:
    """실행(``run_id``·``started_at``, 포인터면 ``prefix``)의 서명본 위치: ``prefix``·``pdf_name``·``pdf_key``·``record_key``."""
    prefix = str(run.get("prefix") or "") or s3.storage_prefix(run, tz_name or REPORT_TIMEZONE)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", str(run.get("run_id") or "report")).strip("-.") or "report"
    pdf_name = f"log-review-{safe}-signed.pdf"
    return {
        "prefix": prefix,
        "pdf_name": pdf_name,
        "pdf_key": f"{prefix}signed/{pdf_name}",
        "record_key": f"{prefix}signed/{RECORD_NAME}",
    }


def previous_pick(pointers: Iterable[Mapping[str, Any]], run: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """이번 실행보다 먼저 시작한 정기(scheduled) 실행 중 가장 늦은 포인터. 수시 실행·자기 자신은 제외."""
    started = parse_stamp(run.get("started_at"))
    if started is None:
        raise ValueError("run.started_at must be YYYY-MM-DDTHH:MM:SSZ")
    best: tuple[Any, str, Mapping[str, Any]] | None = None
    for p in pointers:
        when = parse_stamp(p.get("started_at"))
        if p.get("run_kind") != "scheduled" or when is None or when >= started or p.get("run_id") == run.get("run_id"):
            continue
        cand = (when, str(p.get("run_id", "")), p)
        if best is None or cand[:2] > best[:2]:
            best = cand
    return best[2] if best else None


def pointer_keys(listing: Mapping[str, Any], before: str = "") -> dict[str, Any]:
    """``pointer/`` ListObjectsV2 응답 → ``{state: ok|failed, reason, keys}``. 첫 쪽이 잘렸으면 믿지 않는다(shortcut: 1000개 한도).

    ``before``(실행 ID)가 있으면 그 실행의 포인터보다 앞에 정렬되는 키만 싣는다(실행 ID는 UTC 시작 시각이라 정렬 순서가 시간 순서다).
    """
    status = listing.get("status", -1)
    if status != 200:
        why = "연결 불가·시간 초과" if status == -1 else f"HTTP {status}"
        return {"state": "failed", "reason": f"pointer/ 목록 조회 실패({why})", "keys": []}
    try:
        root = ET.fromstring(listing.get("content") or "")
    except ET.ParseError:
        return {"state": "failed", "reason": "pointer/ 목록 형식 오류", "keys": []}
    names = [(el.tag.rsplit("}", 1)[-1], (el.text or "").strip()) for el in root.iter()]
    if (
        "IsTruncated",
        "true",
    ) in names:  # shortcut: 포인터 1000개(월 1개면 80년) 넘는 쪽 넘김은 안 한다, 그때 목록을 페이지로 읽는다
        return {"state": "failed", "reason": "pointer/ 목록이 너무 많음(첫 쪽을 넘김)", "keys": []}
    keys = [t for n, t in names if n == "Key" and t.startswith(s3.POINTER_PREFIX) and t.endswith(".json")]
    if before:
        keys = [k for k in keys if k < s3.pointer_key(before)]
    return {"state": "ok", "reason": "", "keys": sorted(keys)}


def pointer_history(responses: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """포인터 GET 결과들(``item``=키) → ``{state, reason, pointers}``. 깨진 포인터·사라진 포인터(404)는 건너뛴다.

    읽지 못한 포인터(그 밖의 상태)가 있으면 실패다 — 그 포인터가 직전 실행일 수 있어 더 오래된 실행을 고르면 안 된다.
    """
    pointers: list[dict[str, Any]] = []
    for res in responses:
        status = res.get("status", -1)
        if status == 404:
            continue
        if status != 200:
            return {"state": "failed", "reason": _status_text(str(res.get("item")), status), "pointers": []}
        doc = _json(res)
        if doc and doc.get("run_id") and doc.get("prefix"):
            pointers.append(doc)
    return {"state": "ok", "reason": "", "pointers": pointers}


def _valid_record(doc: Mapping[str, Any] | None, run_id: str) -> bool:
    return bool(
        doc
        and doc.get("run_id") == run_id
        and _SHA256.match(str(doc.get("sha256") or ""))
        and parse_stamp(doc.get("registered_at")) is not None
        and str(doc.get("file_key") or "")
    )


def previous_lookup(
    history: Mapping[str, Any] | None,
    run: Mapping[str, Any],
    response: Mapping[str, Any] | None,
    tz_name: str | None = REPORT_TIMEZONE,
) -> dict[str, Any]:
    """전월 서명본 판정 입력 ``{'state', 'reason', 'run_id', 'started_at', 'month', 'record'}``.

    ``history``: ``{state: ok|failed|disabled, reason, pointers}``. ``response``: 고른 실행의 ``signed/registration.json`` GET
    결과(``status``·``content``), 부르지 않았으면 None. state: ``ok``(record가 None이면 없음), ``first_run``(기준 없음),
    ``failed``, ``disabled``.
    """
    history = history or {}
    state = history.get("state") or "disabled"
    if state == "disabled":
        return {"state": "disabled", "reason": history.get("reason") or "보관 비활성"}
    if state != "ok":
        return {"state": "failed", "reason": history.get("reason") or "포인터 조회 실패"}
    pick = previous_pick(history.get("pointers") or [], run)
    if pick is None:
        return {"state": "first_run", "reason": FIRST_RUN}
    out: dict[str, Any] = {
        "state": "ok",
        "reason": "",
        "run_id": pick.get("run_id", ""),
        "started_at": pick.get("started_at", ""),
        "month": local_iso(pick.get("started_at"), tz_name, "%Y-%m"),
        "record": None,
    }
    return _with_record(out, response)


def _with_record(out: dict[str, Any], response: Mapping[str, Any] | None) -> dict[str, Any]:
    if response is None or response.get("skipped"):
        return {**out, "state": "failed", "reason": "서명본 기록을 조회하지 않음"}
    status = response.get("status", -1)
    if status == 404:
        return out
    if status != 200:
        return {**out, "state": "failed", "reason": _status_text("서명본 기록", status)}
    doc = _json(response)
    if doc is None or not _valid_record(doc, out["run_id"]):
        return {**out, "state": "failed", "reason": "서명본 기록 형식 오류"}
    out["record"] = {k: doc.get(k) for k in ("file_key", "sha256", "size", "registered_at", "review_month")}
    return out


def judge_previous_signed_copy(ctx: dict[str, Any]) -> dict[str, Any]:
    found = ctx["settings"].get(SETTING)
    tz_name = ctx["period"].get("timezone") or REPORT_TIMEZONE
    label = _tz_label(tz_name)

    def _with(out: dict[str, Any], summary: str) -> dict[str, Any]:
        out.update(summary="전월 서명본: " + summary, method=METHOD, criterion=CRITERION)
        return out

    if not isinstance(found, dict):
        return _with(unavailable("전월 서명본 확인 안 함"), "확인 안 함")
    state = found.get("state")
    if state == "first_run":
        return _with(unavailable(FIRST_RUN), FIRST_RUN)
    if state == "disabled":
        return _with(unavailable(found.get("reason") or "보관 비활성"), "확인 안 함")
    if state != "ok":
        return _with(failed(found.get("reason") or "조회 실패"), "확인 실패")
    run_id, record = found.get("run_id", ""), found.get("record")
    expected = ctx["period"].get("month", "")
    off_month = bool(expected) and found.get("month") != expected
    note = f" · 직전 정기 실행이 {expected} 실행이 아님({run_id})" if off_month else ""
    started = f"{local_iso(found.get('started_at'), tz_name)} {label}"
    if record:
        when = f"{local_iso(record.get('registered_at'), tz_name)} {label}"
        rows = [[run_id, started, record.get("file_key", ""), when, record.get("sha256", ""), record.get("size", "")]]
        out = result(AUTO, VERDICT_CHECK if off_month else VERDICT_OK, columns=COLUMNS, rows=rows)
        return _with(out, f"있음({when} · SHA-256 {record.get('sha256', '')}){note}")
    out = result(AUTO, VERDICT_CHECK, columns=COLUMNS, rows=[[run_id, started, "(등록 기록 없음)", "", "", ""]])
    return _with(out, f"없음(직전 정기 실행 {run_id}의 signed/에 등록 기록 없음){note}")


JUDGES = {ITEM: judge_previous_signed_copy}

# ------------------------------------------------------------------ 등록 (Semaphore 템플릿)
PDF_MAGIC = "%PDF-"
SCHEMA_VERSION = 1
_SAFE_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def register_request(run_id: Any, sha256: Any, intake_dir: Any) -> dict[str, str]:
    """등록 입력 검증. 틀리면 ValueError(아무것도 읽거나 올리기 전에 멈춘다).

    반환: ``run_id``·``sha256``(소문자)·``src``(접수 폴더의 ``<run_id>.pdf``)·``pointer_key``(``pointer/<run_id>.json``).
    """
    rid = str(run_id or "").strip()
    if not _SAFE_RUN_ID.match(rid):
        raise ValueError(f"서명본을 등록할 실행 ID가 비었거나 형식이 맞지 않음(영문·숫자·._- 만 허용): {rid!r}")
    digest = str(sha256 or "").strip().lower()
    if not _SHA256.match(digest):
        raise ValueError("서명본 SHA-256은 16진수 64자여야 함(sha256sum 출력의 앞부분)")
    intake = str(intake_dir or "").rstrip("/")
    if not intake.startswith("/"):
        raise ValueError("서명본 접수 폴더(log_review_signed_intake_dir)는 절대 경로여야 함")
    return {"run_id": rid, "sha256": digest, "src": f"{intake}/{rid}.pdf", "pointer_key": s3.pointer_key(rid)}


def file_problems(stat: Mapping[str, Any] | None, head: Any, sha256: Any, max_bytes: Any) -> list[str]:
    """접수 폴더의 파일 검증. 문제 문장 목록(빈 목록 = 통과). ``stat``: ``ansible.builtin.stat``(follow 없이, sha256)."""
    stat = stat or {}
    if not stat.get("exists"):
        return ["서명본 파일이 접수 폴더에 없음"]
    if stat.get("islnk"):
        return ["서명본 파일이 심볼릭 링크임(일반 파일만 받는다)"]
    if not stat.get("isreg"):
        return ["서명본 파일이 일반 파일이 아님"]
    problems: list[str] = []
    size = int(stat.get("size") or 0)
    if size <= 0:
        problems.append("서명본 파일이 비어 있음")
    elif size > int(max_bytes):
        problems.append(f"서명본 파일 크기 {size}바이트가 상한 {int(max_bytes)}바이트를 넘음")
    actual = str(stat.get("checksum") or "").lower()
    if actual != str(sha256 or "").lower():
        problems.append(f"SHA-256 불일치(입력 {str(sha256)[:12]}…, 파일 {actual[:12]}…): 다른 파일이거나 입력 오타")
    if not str(head or "").startswith(PDF_MAGIC):
        problems.append(f"PDF 파일이 아님(파일 머리에 {PDF_MAGIC} 없음)")
    return problems


def register_target(
    request: Mapping[str, Any],
    pointer: Mapping[str, Any] | None,
    summary: Mapping[str, Any] | None,
    record: Mapping[str, Any] | None,
    tz_name: str | None = REPORT_TIMEZONE,
) -> dict[str, Any]:
    """보관소 쪽 검증: ``{problems, prefix, pdf_key, record_key, pdf_name, started_at, review_month}``.

    ``pointer``: ``pointer/<run_id>.json`` GET(정기 실행이고 보관이 끝났다는 증거, 보관 경로도 여기서 정한다).
    ``summary``: ``<prefix>run.json`` GET(그 실행이 Log Review Report를 만들었는지). ``record``: ``signed/registration.json`` GET
    (404여야 함). 응답이 None이면(앞 단계가 실패해 부르지 않음) 그 단계 문제는 앞 단계 문장 하나로 대신한다.
    """
    run_id = str(request.get("run_id", ""))
    out: dict[str, Any] = dict.fromkeys(
        ("prefix", "pdf_key", "record_key", "pdf_name", "started_at", "review_month"), ""
    )
    problems: list[str] = []
    out["problems"] = problems
    pointer = pointer or {}
    status = pointer.get("status", -1)
    if status == 404:
        problems.append(
            f"정기 실행 기록({request.get('pointer_key')})이 없음: 실행 ID 오타, 수시 실행, 보관을 마치지 못한 실행은 등록하지 않는다"
        )
        return out
    if status != 200:
        problems.append(_status_text("정기 실행 기록", status))
        return out
    doc = _json(pointer)
    if (
        not doc
        or doc.get("run_id") != run_id
        or doc.get("run_kind") != "scheduled"
        or parse_stamp(doc.get("started_at")) is None
    ):
        problems.append(f"정기 실행 기록({request.get('pointer_key')})의 형식이 맞지 않음")
        return out
    out["started_at"] = doc["started_at"]
    out.update(keys({"run_id": run_id, "started_at": doc["started_at"], "prefix": doc.get("prefix")}, tz_name))
    if summary is None:
        problems.append("실행 요약을 조회하지 않음")
        return out
    if summary.get("status") != 200:
        problems.append(_status_text("실행 요약(run.json)", summary.get("status", -1)))
    else:
        run = _json(summary) or {}
        report = run.get("report")
        if run.get("state") != "ok" or not isinstance(report, dict) or not report.get("sha256"):
            problems.append("이 실행은 Log Review Report를 만들지 못한 실행임(실행 요약에 보고서 기록 없음)")
        else:
            out["review_month"] = str(run.get("period") or "")[:7]
    if record is None:
        problems.append("서명본 등록 기록을 조회하지 않음")
    elif record.get("status") == 200:
        prev = _json(record) or {}
        problems.append(
            f"이미 등록된 서명본이 있음(등록 일시 {local_iso(prev.get('registered_at'), tz_name)} {_tz_label(tz_name)}, "
            f"SHA-256 {str(prev.get('sha256') or '')[:12]}…): 잠금 버킷이라 덮어쓰지 않는다"
        )
    elif record.get("status") != 404:
        problems.append(_status_text("서명본 등록 기록", record.get("status", -1)))
    return out


def already_kept(head: Mapping[str, Any] | None, md5: Any, size: Any) -> bool:
    """같은 바이트의 서명본 PDF가 그 키에 이미 올라가 있는가. 있으면 다시 올리지 않는다(잠금 버킷이라 버전이 늘지 않게).

    ``head``: 키에 대한 HEAD 응답(``status``, ``etag``, ``content_length``). 200이고 크기와 ETag(단일 PUT은 본문 MD5)가
    접수 파일의 ``size``·``md5``와 모두 같을 때만 참이다. 확실하지 않으면 거짓이라 그대로 올린다.
    """
    head = head or {}
    if head.get("status") != 200 or not md5:
        return False
    etag = str(head.get("etag") or "").strip().strip('"').lower()
    try:
        length = int(head.get("content_length") or "")
    except (TypeError, ValueError):
        return False
    return bool(etag) and etag == str(md5).strip().lower() and length == int(size or -1)


def register_record(
    request: Mapping[str, Any], target: Mapping[str, Any], size: Any, registered_at: str
) -> dict[str, Any]:
    """``signed/registration.json`` 내용. 서명본 PDF가 올라간 뒤에만 쓴다(등록 완료 표시)."""
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": request["run_id"],
        "review_month": target.get("review_month", ""),
        "file_key": target["pdf_key"],
        "sha256": request["sha256"],
        "size": int(size or 0),
        "registered_at": str(registered_at),
    }
