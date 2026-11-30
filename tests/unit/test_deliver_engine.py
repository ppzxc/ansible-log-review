"""전달 엔진(순수 Python): 미룬 실패, S3 키 배치·포인터, 실행 요약, 메일 문서, 보존 정리 판정.

원본 test_host_audit_mail.py(Log Review 첨부·요약 해시)와 test_host_audit_cleanup.py(실패한 Log Review를 남김)의 사례를
이 저장소의 별도 메일·보존 정리 형태로 옮겼다.
"""

import json

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.deferred import (
    defer_failure,
    deferred_failure_message,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.mail import (
    mail_outcome,
    mail_recipients,
    resolve_mail_settings,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.retention import expired_runs
from ansible_collections.ppzxc.log_review.plugins.module_utils.s3 import (
    pointer_document,
    pointer_key,
    resolve_target,
    storage_failure,
    storage_prefix,
    upload_plan,
)
from ansible_collections.ppzxc.log_review.plugins.module_utils.summary import (
    mail_document,
    report_matches,
    run_summary,
)

SHA = "a" * 64
RUN = {"run_id": "lr-20261031T220005Z", "run_kind": "scheduled", "started_at": "2026-10-31T22:00:05Z"}
MODEL = {
    "period": {"label": "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)", "month": "2026-10"},
    "counts": [
        {"key": "auto", "label": "자동 점검", "count": 20},
        {"key": "failed", "label": "조회 실패", "count": 2},
    ],
}
REPORT = {"file_name": "log-review-lr-20261031T220005Z.html", "sha256": SHA, "size": 1234}


@pytest.mark.spec("DLV-008")
def test_deferred_failures_accumulate_without_touching_the_input_and_name_the_run_directory():
    first = defer_failure(None, "s3", "업로드 실패 파일: run.json")
    both = defer_failure(first, "mail", "보내지 않음")
    assert len(first) == 1 and [f["stage"] for f in both] == ["s3", "mail"]
    message = deferred_failure_message(both, "/out/lr-1")
    assert "2건" in message and "/out/lr-1" in message and "[s3]" in message and "[mail]" in message
    assert deferred_failure_message([], "/out/lr-1") == ""
    with pytest.raises(ValueError):
        defer_failure([], "s3", " ")


@pytest.mark.spec("STO-009")
def test_the_bucket_prefix_is_the_report_month_and_the_run_id_and_the_plan_keeps_every_file():
    assert storage_prefix(RUN, "Asia/Seoul") == "2026-11/lr-20261031T220005Z/"  # UTC로는 10월 말이어도 KST는 11월
    plan = upload_plan(["/out/r/run.json", "/out/r/x.html"], "/out/r", "2026-11/r/")
    assert [(p["key"], p["content_type"]) for p in plan] == [
        ("2026-11/r/run.json", "application/json"),
        ("2026-11/r/x.html", "text/html; charset=utf-8"),
    ]
    with pytest.raises(ValueError):
        upload_plan(["/etc/passwd"], "/out/r", "p/")


@pytest.mark.spec("STO-010")
def test_the_pointer_marks_a_scheduled_run_and_the_target_problems_name_only_env_variables():
    assert pointer_key(RUN["run_id"]) == "pointer/lr-20261031T220005Z.json"
    doc = pointer_document(RUN, "2026-11/lr-20261031T220005Z/")
    assert doc["run_kind"] == "scheduled" and doc["prefix"].startswith("2026-11/")
    ok = resolve_target({"endpoint": "http://s3.example.com:9000", "bucket": "log-review"}, "ak", "sk")
    assert ok["problems"] == []
    bad = resolve_target({"endpoint": "s3.example.com", "bucket": "X"}, "", "sk-value-never-shown")
    text = " ".join(bad["problems"])
    assert "LOG_REVIEW_S3_ACCESS_KEY" in text and "sk-value-never-shown" not in text and "s3.example.com" not in text
    assert "연결" not in storage_failure([], {"uploaded": 2, "failed": []}, "scheduled", 200)
    assert "run.json" in storage_failure([], {"uploaded": 1, "failed": ["run.json"]}, "on_demand", None)
    assert "포인터" in storage_failure([], {"uploaded": 1, "failed": []}, "scheduled", 500)


@pytest.mark.spec("MAI-009")
def test_the_mail_document_carries_run_id_period_sha_and_status_counts_and_the_summary_has_no_address():
    summary = run_summary(MODEL, RUN, REPORT, "")
    assert summary["report"]["sha256"] == SHA and summary["counts"][1] == {
        "key": "failed",
        "label": "조회 실패",
        "count": 2,
    }
    doc = mail_document(summary, "S3 log-review/2026-11/lr-20261031T220005Z/")
    assert doc["run_id"] == RUN["run_id"] and doc["period"] == "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)"
    assert (
        doc["report"]["sha256"] == SHA and doc["attach"] is True and "조회 실패" in json.dumps(doc, ensure_ascii=False)
    )
    assert "@" not in json.dumps(summary)
    assert mail_document(summary, "x") == mail_document(json.loads(json.dumps(summary)), "x")  # 재발송은 같은 메일


@pytest.mark.spec("MAI-010")
def test_a_failed_report_gives_a_mail_without_attachment_that_says_why():
    summary = run_summary(None, RUN, None, "작성 중단: [RPT-001] Build the Log Review Report model")
    doc = mail_document(summary, "로컬 lr-20261031T220005Z/")
    assert doc["attach"] is False and doc["report"] is None and "RPT-001" in doc["problem"]
    assert doc["subject"].startswith("[로그 점검]") and "실패" in doc["subject"]
    assert summary["state"] == "report_failed"


@pytest.mark.spec("MAI-011")
def test_a_resend_only_goes_out_when_the_archived_report_hash_equals_the_recorded_one():
    summary = run_summary(MODEL, RUN, REPORT, "")
    assert report_matches(summary, SHA) is True
    assert report_matches(summary, "b" * 64) is False
    assert report_matches(run_summary(None, RUN, None, "x"), SHA) is False


@pytest.mark.spec("MAI-012")
def test_mail_settings_take_recipients_from_the_block_and_never_a_password_from_it():
    block = {"host": "smtp.example.com", "from": "lr@example.com", "to": "a@example.com, A@example.com b@example.com"}
    ok = resolve_mail_settings(block)
    assert ok["problems"] == [] and ok["to"] == ["a@example.com", "b@example.com"] and ok["port"] == 587
    assert mail_recipients(["x@example.com", "bad"]) == {"addresses": ["x@example.com"], "invalid": 1}
    leaked = resolve_mail_settings({**block, "password": "pw-value"})
    assert any("LOG_REVIEW_SMTP_PASSWORD" in p for p in leaked["problems"]) and "pw-value" not in str(
        leaked["problems"]
    )
    assert any("받는 사람" in p for p in resolve_mail_settings({**block, "to": ""})["problems"])
    assert any("LOG_REVIEW_SMTP_PASSWORD" in p for p in resolve_mail_settings(block, "user", False)["problems"])


@pytest.mark.spec("MAI-013")
def test_a_partial_send_is_a_failure_and_the_error_has_no_address():
    sent = {"msg": "Mail sent successfully"}
    assert mail_outcome({"results": [sent]}, [])["sent"] is True
    refused = mail_outcome(
        {"results": [sent, {"failed": True, "msg": "Failed to send mail to 'a@example.com'"}]}, ["a@example.com"]
    )
    assert refused["sent"] is False and "a@example.com" not in refused["error"] and "1명 실패" in refused["error"]


def _files(*pairs: tuple[str, str]) -> list[dict[str, str]]:
    return [{"path": f"/out/{d}/{n}"} for d, n in pairs]


@pytest.mark.spec("RET-003")
def test_retention_removes_only_old_successful_run_directories_and_keeps_failed_or_unknown_ones():
    dirs = [
        {"path": f"/out/{n}"}
        for n in (
            "lr-20260101T000000Z",
            "lr-20260102T000000Z",
            "lr-20260103T000000Z",
            "lr-20260104T000000Z",
            "lr-20261031T220005Z",
            "pointer",
            "notes",
        )
    ]
    files = _files(
        ("lr-20260101T000000Z", "run.json"),
        ("lr-20260102T000000Z", "run.json"),
        ("lr-20260102T000000Z", "failed.json"),  # 실패한 실행
        # lr-20260103: 요약 없음(중간에 죽은 실행) -> 남긴다
        ("lr-20260104T000000Z", "run.json"),
        ("lr-20261031T220005Z", "run.json"),
    )
    now = "2026-10-31T22:00:05Z"
    gone = expired_runs(dirs, files, now, 30, "/out/lr-20261031T220005Z")
    assert gone == ["/out/lr-20260101T000000Z", "/out/lr-20260104T000000Z"]
    assert expired_runs(dirs, files, now, 30, "/out/lr-20260101T000000Z") == ["/out/lr-20260104T000000Z"]  # 자기 자신
    assert expired_runs(dirs, files, "2026-01-10T00:00:00Z", 30, "/out/x") == []  # 아직 보존 기간 안


DASHBOARD_MODEL = {
    **MODEL,
    "dashboard": {
        "attention_limit": 2,
        "attention": [
            {"part": 1, "no": 3, "title": "관리자 로그인", "summary": "비정상 출발지 203.0.113.9 / admin"},
            {"part": 1, "no": 7, "title": "권한 변경", "summary": "sudo 3건"},
            {"part": 3, "no": 2, "title": "수집 공백", "summary": "host-a 2일"},
        ],
        "part3": [
            {"no": 1, "title": "보존 기간", "status": "auto", "status_label": "자동 점검", "verdict": "이상 없음"},
            {"no": 2, "title": "수집 공백", "status": "failed", "status_label": "조회 실패", "verdict": "확인 필요"},
        ],
        "previous_signed": "전월 서명본 없음",
        "unchecked_part1": [4, 9],
    },
}


@pytest.mark.spec("MAI-014")
def test_the_mail_dashboard_has_cards_attention_titles_and_part3_status_but_no_summary_text():
    summary = run_summary(DASHBOARD_MODEL, RUN, REPORT, "")
    doc = mail_document(summary, "x")
    board = doc["dashboard"]
    assert [a["title"] for a in board["attention"]] == ["관리자 로그인", "권한 변경"]  # 상한만큼
    assert board["attention_more"] == 1 and board["attention"][0] == {"part": 1, "no": 3, "title": "관리자 로그인"}
    assert board["part3"][1] == {"no": 2, "title": "수집 공백", "status": "failed", "status_label": "조회 실패"}
    assert board["unchecked_part1"] == [4, 9]
    text = json.dumps(doc, ensure_ascii=False)
    assert (
        "203.0.113.9" not in text and "host-a" not in text and "sudo" not in text
    )  # 항목 요약문(계정·주소)은 싣지 않는다
    assert mail_document(summary, "x") == mail_document(json.loads(json.dumps(summary)), "x")


@pytest.mark.spec("MAI-014")
def test_an_archived_summary_without_a_dashboard_still_gives_an_empty_one():
    old = run_summary(MODEL, RUN, REPORT, "")
    old.pop("dashboard", None)  # 대시보드 도입 전 보관본(재발송)
    board = mail_document(old, "x")["dashboard"]
    assert board == {"attention": [], "attention_more": 0, "part3": [], "unchecked_part1": []}
