"""전월 서명본 확인(3부 6번)과 서명본 등록 검증(원본 test_host_audit_log_review_signed.py에서 옮긴 사례).

판정 엔진 경계의 테스트다. 보관소 응답은 fixture(example 값·가짜 해시)로 넣는다. 포인터는 이 저장소의
``pointer/<run_id>.json``({run_id, run_kind, started_at, prefix})이고 실행 요약은 ``run.json``이다.
"""

import json
from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import signed
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period

TZ = "Asia/Seoul"
RUN_ID = "lr-20261130T220000Z"  # 12월 1일 07:00 KST 정기 실행 -> 11월 점검
STARTED = "2026-11-30T22:00:05Z"
PREV_ID = "lr-20261031T220000Z"  # 직전 정기 실행(11월 1일 07:00 KST) -> 10월 점검, 그 서명본이 '전월 서명본'
PREV_STARTED = "2026-10-31T22:00:05Z"
PREV_PREFIX = f"2026-11/{PREV_ID}/"
SHA = "a" * 64
ITEM = "part3.previous_signed_copy"
RUN = {"run_id": RUN_ID, "run_kind": "scheduled", "started_at": STARTED}
POINTERS = [
    {
        "run_id": "lr-20260930T220000Z",
        "run_kind": "scheduled",
        "started_at": "2026-09-30T22:00:04Z",
        "prefix": "2026-10/lr-20260930T220000Z/",
    },
    {"run_id": PREV_ID, "run_kind": "scheduled", "started_at": PREV_STARTED, "prefix": PREV_PREFIX},
]


def _record(**over: Any) -> dict[str, Any]:
    rec = {
        "schema_version": 1,
        "run_id": PREV_ID,
        "review_month": "2026-10",
        "file_key": f"{PREV_PREFIX}signed/log-review-{PREV_ID}-signed.pdf",
        "sha256": SHA,
        "size": 123456,
        "registered_at": "2026-11-05T05:30:00Z",
    }
    rec.update(over)
    return rec


def _model(signed_input: Any) -> dict[str, Any]:
    meta = {
        "run_id": RUN_ID,
        "run_kind": "scheduled",
        "started_at": STARTED,
        "generated_at": STARTED,
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": {"collection_targets": {"hosts": [], "devices": []}, "previous_signed_copy": signed_input},
    }
    m = build_model({}, meta)
    assert m["errors"] == []
    return next(i for i in m["part3"] if i["key"] == ITEM)


def _lookup(response: Any, history: Any = None) -> dict[str, Any]:
    history = {"state": "ok", "reason": "", "pointers": POINTERS} if history is None else history
    return signed.previous_lookup(history, RUN, response, TZ)


def _ok(doc: Any) -> dict[str, Any]:
    return {"status": 200, "content": json.dumps(doc)}


@pytest.mark.spec("SGN-001")
def test_a_registered_previous_copy_is_there_with_its_kst_time_and_hash():
    item = _model(_lookup(_ok(_record())))
    assert item["status"] == "auto" and item["verdict"] == "이상 없음"
    assert item["summary"] == f"전월 서명본: 있음(2026-11-05 14:30 KST · SHA-256 {SHA})"
    assert any(PREV_ID in str(c) for row in item["rows"] for c in row)


@pytest.mark.spec("SGN-001")
def test_no_record_in_the_previous_run_is_none_and_needs_a_look():
    item = _model(_lookup({"status": 404, "content": ""}))
    assert item["status"] == "auto" and item["verdict"] == "확인 필요"
    assert item["summary"].startswith("전월 서명본: 없음") and PREV_ID in item["summary"]


@pytest.mark.spec("SGN-001")
def test_a_failed_pointer_lookup_or_record_read_is_a_query_failure_not_none():
    item = _model(_lookup(None, {"state": "failed", "reason": "pointer/ 목록 조회 실패(status=403)", "pointers": []}))
    assert item["status"] == "failed" and "pointer/ 목록 조회 실패" in item["status_label"]
    assert item["summary"] == "전월 서명본: 확인 실패"
    item = _model(_lookup({"status": 403, "content": ""}))
    assert item["status"] == "failed" and item["status_label"] == "조회 실패(서명본 기록 HTTP 403)"
    item = _model(_lookup({"status": -1, "content": ""}))
    assert item["status"] == "failed" and "연결 불가" in item["status_label"]


@pytest.mark.spec("SGN-001")
def test_a_damaged_record_is_a_failure_not_a_signed_copy():
    for content in ("{not json", json.dumps(_record(sha256="xyz")), json.dumps(_record(run_id="lr-other"))):
        item = _model(_lookup({"status": 200, "content": content}))
        assert item["status"] == "failed" and "서명본 기록 형식 오류" in item["status_label"], content


@pytest.mark.spec("SGN-001")
def test_storage_off_or_no_lookup_is_unavailable():
    item = _model(_lookup(None, {"state": "disabled", "reason": "보관 비활성(log_review_s3 설정 없음)"}))
    assert item["status"] == "unavailable" and "보관 비활성" in item["status_label"]
    assert _model(None)["status"] == "unavailable"


@pytest.mark.spec("SGN-001")
def test_a_previous_run_that_is_not_last_months_is_flagged_even_with_a_copy():
    """직전 정기 실행이 실패해 포인터가 없으면 그 전 실행이 고른다: 전월 서명본이 아니므로 확인 필요."""
    history = {"state": "ok", "reason": "", "pointers": POINTERS[:1]}
    rec = _record(run_id="lr-20260930T220000Z", review_month="2026-09")
    item = _model(_lookup(_ok(rec), history))
    assert item["verdict"] == "확인 필요" and "직전 정기 실행이 2026-11 실행이 아님" in item["summary"]


@pytest.mark.spec("SGN-001")
def test_the_pick_skips_on_demand_runs_and_later_runs():
    on_demand = {"run_id": "lr-20261115T010000Z", "run_kind": "on_demand", "started_at": "2026-11-15T01:00:00Z"}
    later = {"run_id": "lr-20261231T220000Z", "run_kind": "scheduled", "started_at": "2026-12-31T22:00:00Z"}
    picked = signed.previous_pick([on_demand, later, *POINTERS], RUN)
    assert picked is not None and picked["run_id"] == PREV_ID
    assert signed.previous_pick([on_demand, later], RUN) is None


@pytest.mark.spec("SGN-002")
def test_the_first_scheduled_run_without_a_legacy_setting_is_a_baseline_not_none():
    item = _model(_lookup(None, {"state": "ok", "reason": "", "pointers": []}))
    assert item["status"] == "unavailable" and item["status_label"] == "점검 불가(기준 없음(첫 정기 실행))"
    assert item["summary"] == "전월 서명본: 기준 없음(첫 정기 실행)"
    assert not item["summary"].startswith("전월 서명본: 없음")


@pytest.mark.spec("SGN-002")
def test_the_legacy_record_of_the_old_archive_is_read_when_there_is_no_own_pointer():
    legacy = {"run_id": "ha-20261031T220000Z", "run_kind": "scheduled", "started_at": PREV_STARTED}
    rec = _record(run_id=legacy["run_id"])
    keys = signed.keys(legacy, TZ)
    assert keys["record_key"] == "2026-11/ha-20261031T220000Z/signed/registration.json"
    got = signed.previous_lookup({"state": "ok", "reason": "", "pointers": [legacy]}, RUN, _ok(rec), TZ)
    item = _model(got)
    assert item["verdict"] == "이상 없음" and SHA in item["summary"]


@pytest.mark.spec("SGN-001")
def test_the_lookup_reads_the_record_of_the_pointer_run():
    keys = signed.keys({"run_id": PREV_ID, "started_at": PREV_STARTED, "prefix": PREV_PREFIX}, TZ)
    assert keys["record_key"] == f"{PREV_PREFIX}signed/registration.json"
    assert keys["pdf_key"] == f"{PREV_PREFIX}signed/log-review-{PREV_ID}-signed.pdf"


# ------------------------------------------------------------------ 포인터 목록 → 직전 정기 실행 고르기 입력


def _listing(keys, truncated=False, status=200):
    items = "".join(f"<Contents><Key>{k}</Key></Contents>" for k in keys)
    flag = "true" if truncated else "false"
    body = f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>{flag}</IsTruncated>{items}</ListBucketResult>'
    return {"status": status, "content": body}


def _got(pointer, key=None):
    return {"status": 200, "content": json.dumps(pointer), "item": key or f"pointer/{pointer['run_id']}.json"}


@pytest.mark.spec("SGN-008")
def test_the_pointer_listing_names_the_pointers_to_read():
    got = signed.pointer_keys(_listing([f"pointer/{PREV_ID}.json", "pointer/", "pointer/notes.txt"]))
    assert got == {"state": "ok", "reason": "", "keys": [f"pointer/{PREV_ID}.json"]}


@pytest.mark.spec("SGN-008")
def test_the_pointer_listing_can_be_limited_to_runs_before_this_one():
    keys = [f"pointer/lr-2026{m:02d}01T220000Z.json" for m in (1, 3, 5)]
    got = signed.pointer_keys(_listing(keys), "lr-20260301T220000Z")
    assert got["keys"] == keys[:1]


@pytest.mark.spec("SGN-008")
@pytest.mark.parametrize(
    ("listing", "needle"),
    [
        (_listing([], status=403), "pointer/ 목록 조회 실패(HTTP 403)"),
        (_listing([], status=-1), "연결 불가"),
        (_listing(["pointer/a.json"], truncated=True), "너무 많음"),
        ({"status": 200, "content": "<not xml"}, "형식 오류"),
    ],
)
def test_a_listing_that_cannot_be_trusted_is_a_failure(listing, needle):
    got = signed.pointer_keys(listing)
    assert got["state"] == "failed" and needle in got["reason"] and got["keys"] == []


@pytest.mark.spec("SGN-008")
def test_the_history_keeps_readable_pointers_and_skips_damaged_ones():
    ok = _got(POINTERS[1])
    damaged = {"status": 200, "content": "{no", "item": "pointer/x.json"}
    missing = {"status": 404, "content": "", "item": "pointer/y.json"}
    hist = signed.pointer_history([ok, damaged, missing])
    assert hist == {"state": "ok", "reason": "", "pointers": [POINTERS[1]]}
    assert signed.previous_pick(hist["pointers"], RUN) == POINTERS[1]


@pytest.mark.spec("SGN-008")
def test_a_pointer_that_cannot_be_read_fails_the_history_instead_of_picking_an_older_run():
    hist = signed.pointer_history([_got(POINTERS[0]), {"status": 503, "content": "", "item": "pointer/z.json"}])
    assert hist["state"] == "failed" and "pointer/z.json HTTP 503" in hist["reason"]


# ------------------------------------------------------------------ 등록: 입력·파일·보관소 검증 (잘못 올리면 지울 수 없다)

INTAKE = "/srv/log-review/_signed_intake"


def _request(**over: Any) -> dict[str, str]:
    args = {"run_id": PREV_ID, "sha256": SHA.upper(), "intake_dir": INTAKE + "/"}
    args.update(over)
    return signed.register_request(**args)


@pytest.mark.spec("SGN-003")
def test_the_request_takes_only_a_run_id_and_a_hash_and_names_the_intake_file():
    assert _request() == {
        "run_id": PREV_ID,
        "sha256": SHA,
        "src": f"{INTAKE}/{PREV_ID}.pdf",
        "pointer_key": f"pointer/{PREV_ID}.json",
    }


@pytest.mark.spec("SGN-003")
@pytest.mark.parametrize(
    "over",
    [
        {"run_id": ""},
        {"run_id": "../lr-1"},
        {"run_id": "lr 1"},
        {"run_id": "-lr"},
        {"sha256": ""},
        {"sha256": "a" * 63},
        {"sha256": "g" * 64},
        {"sha256": SHA + " x"},
        {"intake_dir": ""},
        {"intake_dir": "relative/dir"},
    ],
)
def test_a_malformed_request_stops_before_anything_is_read(over):
    with pytest.raises(ValueError):
        _request(**over)


def _stat(**over: Any) -> dict[str, Any]:
    st = {"exists": True, "isreg": True, "islnk": False, "size": 2048, "checksum": SHA}
    st.update(over)
    return st


@pytest.mark.spec("SGN-004")
def test_a_matching_pdf_has_no_file_problem():
    assert signed.file_problems(_stat(), "%PDF-", SHA, 20 * 1024 * 1024) == []


@pytest.mark.spec("SGN-004")
@pytest.mark.parametrize(
    ("stat", "head", "needle"),
    [
        ({"exists": False}, "", "없음"),
        ({"islnk": True, "isreg": False}, "%PDF-", "심볼릭 링크"),
        ({"isreg": False}, "%PDF-", "일반 파일이 아님"),
        ({"size": 0}, "%PDF-", "비어 있음"),
        ({"size": 30 * 1024 * 1024}, "%PDF-", "상한"),
        ({"checksum": "b" * 64}, "%PDF-", "SHA-256 불일치"),
        ({}, "PK\x03\x04", "PDF 파일이 아님"),
    ],
)
def test_every_bad_file_is_refused(stat, head, needle):
    problems = signed.file_problems(_stat(**stat), head, SHA, 20 * 1024 * 1024)
    assert any(needle in p for p in problems), problems


POINTER = {"run_id": PREV_ID, "run_kind": "scheduled", "started_at": PREV_STARTED, "prefix": PREV_PREFIX}
SUMMARY = {"state": "ok", "run_id": PREV_ID, "period": "2026-10-01 ~ 2026-10-31", "report": {"sha256": "c" * 64}}


def _target(pointer=None, summary=None, record=None):
    pointer = _ok(POINTER) if pointer is None else pointer
    summary = _ok(SUMMARY) if summary is None else summary
    record = {"status": 404, "content": ""} if record is None else record
    return signed.register_target(_request(), pointer, summary, record, TZ)


@pytest.mark.spec("SGN-005")
def test_a_finished_scheduled_run_with_a_report_and_no_copy_yet_is_the_target():
    t = _target()
    assert t["problems"] == []
    assert t["pdf_key"] == f"{PREV_PREFIX}signed/log-review-{PREV_ID}-signed.pdf"
    assert t["record_key"] == f"{PREV_PREFIX}signed/registration.json"
    assert t["review_month"] == "2026-10"


@pytest.mark.spec("SGN-005")
@pytest.mark.parametrize(
    ("kw", "needle"),
    [
        ({"pointer": {"status": 404, "content": ""}}, f"정기 실행 기록(pointer/{PREV_ID}.json)이 없음"),
        ({"pointer": {"status": 403, "content": ""}}, "정기 실행 기록 HTTP 403"),
        ({"pointer": {"status": -1, "content": ""}}, "연결 불가"),
        ({"pointer": _ok({**POINTER, "run_kind": "on_demand"})}, "형식이 맞지 않음"),
        ({"pointer": _ok({**POINTER, "run_id": "lr-other"})}, "형식이 맞지 않음"),
        ({"summary": {"status": 404, "content": ""}}, "실행 요약(run.json) HTTP 404"),
        ({"summary": _ok({"state": "report_failed", "report": None})}, "Log Review Report를 만들지 못한 실행"),
        ({"record": _ok(_record())}, "이미 등록된 서명본이 있음(등록 일시 2026-11-05 14:30 KST"),
        ({"record": {"status": 500, "content": ""}}, "서명본 등록 기록 HTTP 500"),
    ],
)
def test_every_bucket_side_mismatch_is_refused(kw, needle):
    problems = _target(**kw)["problems"]
    assert any(needle in p for p in problems), problems


@pytest.mark.spec("SGN-006")
def test_the_record_carries_the_verified_hash_size_and_time_and_reads_back_as_there():
    t = _target()
    rec = signed.register_record(_request(), t, 2048, "2026-11-05T05:30:00Z")
    assert rec == {
        "schema_version": 1,
        "run_id": PREV_ID,
        "review_month": "2026-10",
        "file_key": t["pdf_key"],
        "sha256": SHA,
        "size": 2048,
        "registered_at": "2026-11-05T05:30:00Z",
    }
    item = _model(_lookup(_ok(rec)))  # 등록과 확인이 같은 형식을 쓴다
    assert item["verdict"] == "이상 없음" and SHA in item["summary"]


MD5 = "0123456789abcdef0123456789abcdef"


def _head(status=200, etag=f'"{MD5}"', length="4096"):
    return {"status": status, "etag": etag, "content_length": length}


@pytest.mark.spec("SGN-007")
def test_the_same_bytes_already_in_the_bucket_are_not_uploaded_again():
    assert signed.already_kept(_head(), MD5, 4096) is True
    assert signed.already_kept(_head(etag=MD5.upper()), MD5, 4096) is True


@pytest.mark.spec("SGN-007")
@pytest.mark.parametrize(
    "head",
    [
        _head(status=404),
        _head(status=403),
        _head(status=-1),
        _head(status=503),
        _head(etag='"' + "f" * 32 + '"'),
        _head(length="4097"),
        _head(etag=""),
        _head(length=""),
        _head(length="abc"),
        {},
        None,
    ],
)
def test_anything_short_of_a_certain_match_uploads(head):
    assert signed.already_kept(head, MD5, 4096) is False


@pytest.mark.spec("SGN-007")
def test_without_a_local_md5_the_upload_is_never_skipped():
    assert signed.already_kept(_head(), "", 4096) is False
