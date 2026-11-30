"""서명본 등록과 전월 서명본 확인 E2E: 실제 ``ansible-playbook``을 가짜 S3(·OpenObserve)로 돈다(원본 test_host_audit_log_review_sign.py).

잠금 버킷이라 잘못 올리면 지울 수 없으므로 검증에 걸리는 입력은 PUT이 하나도 없어야 한다. 성공하면 PDF → 등록 기록 순서로
올리고 접수 파일을 지우며, 그 기록을 다음 달 정기 실행의 보고서가 '전월 서명본: 있음'으로 읽는다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.fakes.fake_openobserve import FakeOpenObserve
from tests.fakes.fake_s3 import FakeS3

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
BUCKET = "log-review"
PREV_ID = "lr-20261031T220005Z"  # 11월 1일 07:00 KST 정기 실행 -> 10월 점검
PREV_STARTED = "2026-10-31T22:00:05Z"
PREFIX = f"2026-11/{PREV_ID}/"
PDF_KEY = f"{PREFIX}signed/log-review-{PREV_ID}-signed.pdf"
RECORD_KEY = f"{PREFIX}signed/registration.json"
NEXT_NOW = "2026-11-30T22:00:05Z"  # 12월 1일 07:00 KST 정기 실행 -> 11월 점검
PDF = b"%PDF-1.7\n% signed scan fixture\n" + bytes(range(256)) * 8 + b"\n%%EOF\n"
S3_KEYS = {"LOG_REVIEW_S3_ACCESS_KEY": "ak-fixture", "LOG_REVIEW_S3_SECRET_KEY": "sk-fixture-only"}
LEGACY_KEYS = {"LOG_REVIEW_LEGACY_S3_ACCESS_KEY": "legacy-ak", "LOG_REVIEW_LEGACY_S3_SECRET_KEY": "legacy-sk-only"}


def _bin(name: str) -> str:
    return shutil.which(name) or str(Path(sys.executable).parent / name)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _env(tmp_path: Path, url: str | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOG_REVIEW_")}
    env["LOG_REVIEW_OUTPUT_ROOT"] = str(tmp_path / "output")
    if url:
        env.update(
            LOG_REVIEW_OPENOBSERVE_URL=url,
            LOG_REVIEW_OPENOBSERVE_ORG="acme",
            LOG_REVIEW_OPENOBSERVE_USERNAME="reader-fixture",
            LOG_REVIEW_OPENOBSERVE_PASSWORD="p4ss-fixture-only",
        )
    env.update(extra or {})
    return env


def _blocks(tmp_path: Path, s3: FakeS3, **more: Any) -> list[str]:
    path = tmp_path / "blocks.json"
    path.write_text(json.dumps({"log_review_s3": {"endpoint": s3.url, "bucket": s3.bucket}, **more}), encoding="utf-8")
    return ["-e", f"@{path}"]


def _intake(tmp_path: Path) -> Path:
    return tmp_path / "output" / "_signed_intake"


def _put_pdf(tmp_path: Path, data: bytes = PDF, name: str = f"{PREV_ID}.pdf") -> Path:
    folder = _intake(tmp_path)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(data)
    return path


def _sign(tmp_path: Path, s3: FakeS3, sha: str, run_id: str = PREV_ID, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_bin("ansible-playbook"), "playbooks/register_signed.yml", "-e", f"log_review_signed_run_id={run_id}",
         "-e", f"log_review_signed_sha256={sha}", *_blocks(tmp_path, s3), *args],
        cwd=ROOT, env=_env(tmp_path, None, S3_KEYS), capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip


def _pointer(
    run_id: str = PREV_ID, started: str = PREV_STARTED, kind: str = "scheduled", prefix: str = PREFIX
) -> bytes:
    return json.dumps(
        {"schema_version": 1, "run_id": run_id, "run_kind": kind, "started_at": started, "prefix": prefix}
    ).encode()


def _summary(state: str = "ok") -> bytes:
    report = {"file_name": f"log-review-{PREV_ID}.html", "sha256": "c" * 64, "size": 10} if state == "ok" else None
    return json.dumps(
        {"schema_version": 1, "run_id": PREV_ID, "state": state, "period": "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)",
         "report": report}
    ).encode()  # fmt: skip


@pytest.fixture
def s3():
    server = FakeS3(BUCKET)
    server.objects[f"pointer/{PREV_ID}.json"] = _pointer()
    server.objects[PREFIX + "run.json"] = _summary()
    yield server
    server.close()


def _said(done: subprocess.CompletedProcess[str]) -> str:
    return done.stdout + done.stderr


@pytest.mark.spec("SGN-009")
@pytest.mark.spec("SGN-010")
@pytest.mark.spec("SGN-011")
@pytest.mark.spec("SGN-012")
@pytest.mark.spec("SGN-013")
@pytest.mark.spec("SGN-014")
@pytest.mark.spec("SGN-015")
@pytest.mark.spec("SGN-016")
@pytest.mark.spec("SGN-017")
@pytest.mark.spec("SGN-018")
@pytest.mark.spec("SGN-019")
@pytest.mark.spec("SGN-020")
@pytest.mark.spec("SGN-021")
@pytest.mark.spec("SGN-022")
@pytest.mark.spec("SGN-023")
@pytest.mark.spec("SGN-024")
def test_a_verified_copy_is_kept_with_its_record_and_the_intake_file_goes_away(tmp_path, s3):
    path = _put_pdf(tmp_path)
    sha = _sha(PDF)
    done = _sign(tmp_path, s3, sha.upper())
    assert done.returncode == 0, _said(done)
    assert s3.puts() == [PDF_KEY, RECORD_KEY]  # PDF가 먼저, 등록 완료 표시인 기록이 나중
    assert s3.objects[PDF_KEY] == PDF and s3.headers[PDF_KEY]["content-type"] == "application/pdf"
    record = json.loads(s3.objects[RECORD_KEY])
    assert record["sha256"] == sha and record["size"] == len(PDF) and record["file_key"] == PDF_KEY
    assert record["run_id"] == PREV_ID and record["review_month"] == "2026-10"
    assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", record["registered_at"])
    assert not path.exists()  # 둘 다 올라간 뒤에만 접수 파일을 지운다
    assert "sk-fixture-only" not in _said(done)


@pytest.mark.spec("SGN-017")
def test_registering_the_same_run_again_stops_without_overwriting(tmp_path, s3):
    sha = _sha(PDF)
    _put_pdf(tmp_path)
    assert _sign(tmp_path, s3, sha).returncode == 0
    _put_pdf(tmp_path)
    again = _sign(tmp_path, s3, sha)
    assert again.returncode != 0 and "이미 등록된 서명본이 있음" in _said(again)
    assert s3.puts() == [PDF_KEY, RECORD_KEY]
    assert _intake(tmp_path).joinpath(f"{PREV_ID}.pdf").exists()


@pytest.mark.spec("SGN-018")
@pytest.mark.spec("SGN-019")
@pytest.mark.spec("SGN-024")
def test_a_rerun_after_a_failed_record_does_not_upload_the_same_pdf_again(tmp_path, s3):
    sha = _sha(PDF)
    path = _put_pdf(tmp_path)
    s3.put_errors[RECORD_KEY] = 503
    first = _sign(tmp_path, s3, sha)
    assert first.returncode != 0 and "등록 기록 업로드 status=503" in _said(first)
    assert s3.puts() == [PDF_KEY, RECORD_KEY] and path.exists()  # PDF는 올라갔고 접수 파일은 그대로
    s3.put_errors.clear()
    second = _sign(tmp_path, s3, sha)
    assert second.returncode == 0, _said(second)
    assert s3.puts() == [PDF_KEY, RECORD_KEY, RECORD_KEY]  # PDF는 한 번만, 기록만 다시
    assert json.loads(s3.objects[RECORD_KEY])["sha256"] == sha and not path.exists()


@pytest.mark.spec("SGN-019")
def test_a_different_pdf_under_the_same_key_is_still_uploaded(tmp_path, s3):
    s3.objects[PDF_KEY] = b"%PDF-1.7\nan older upload\n"
    _put_pdf(tmp_path)
    done = _sign(tmp_path, s3, _sha(PDF))
    assert done.returncode == 0, _said(done)
    assert s3.puts()[0] == PDF_KEY and s3.objects[PDF_KEY] == PDF


@pytest.mark.spec("SGN-009")
@pytest.mark.spec("SGN-010")
@pytest.mark.spec("SGN-011")
@pytest.mark.spec("SGN-012")
@pytest.mark.spec("SGN-013")
@pytest.mark.spec("SGN-014")
@pytest.mark.spec("SGN-015")
@pytest.mark.spec("SGN-016")
@pytest.mark.spec("SGN-017")
@pytest.mark.parametrize(
    "case",
    ["wrong_hash", "not_pdf", "symlink", "too_big", "unknown_run", "no_report", "on_demand", "bad_run_id", "bad_sha"],
)
def test_a_copy_that_fails_any_check_uploads_nothing_and_stays_in_the_intake(tmp_path, s3, case):
    sha, run_id, extra, needle = _sha(PDF), PREV_ID, [], ""
    if case == "wrong_hash":
        path, sha, needle = _put_pdf(tmp_path), "0" * 64, "SHA-256 불일치"
    elif case == "not_pdf":
        data = b"PK\x03\x04 not a pdf"
        path, sha, needle = _put_pdf(tmp_path, data), _sha(data), "PDF 파일이 아님"
    elif case == "symlink":
        real = _put_pdf(tmp_path, name="elsewhere.pdf")
        path = _intake(tmp_path) / f"{PREV_ID}.pdf"
        path.symlink_to(real)
        needle = "심볼릭 링크"
    elif case == "too_big":
        path, extra, needle = _put_pdf(tmp_path), ["-e", "log_review_signed_max_bytes=100"], "상한"
    elif case == "unknown_run":  # 형식은 맞지만 정기 실행 기록이 없는 실행 ID(오타)
        run_id = "lr-20261031T220006Z"
        path, needle = _put_pdf(tmp_path, name=f"{run_id}.pdf"), f"정기 실행 기록(pointer/{run_id}.json)이 없음"
    elif case == "no_report":  # 보고서를 만들지 못한 실행
        s3.objects[PREFIX + "run.json"] = _summary("report_failed")
        path, needle = _put_pdf(tmp_path), "Log Review Report를 만들지 못한 실행"
    elif case == "on_demand":  # 수시 실행의 서명본은 거부한다
        s3.objects[f"pointer/{PREV_ID}.json"] = _pointer(kind="on_demand")
        path, needle = _put_pdf(tmp_path), "형식이 맞지 않음"
    elif case == "bad_run_id":
        run_id = "../etc"
        path, needle = _put_pdf(tmp_path), "형식이 맞지 않음"
    else:
        path, sha, needle = _put_pdf(tmp_path), "xyz", "SHA-256은 16진수 64자"
    done = _sign(tmp_path, s3, sha, run_id, *extra)
    assert done.returncode != 0
    assert needle in _said(done), _said(done)[-3000:]
    assert s3.puts() == []
    assert path.exists() or path.is_symlink()
    assert "sk-fixture-only" not in _said(done)


# ------------------------------------------------------------------ 다음 달 정기 실행의 전월 서명본 확인


def _next_run(
    tmp_path: Path, s3: FakeS3, *args: str, kind: str = "scheduled", extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    with FakeOpenObserve() as o2:
        return subprocess.run(
            [_bin("ansible-playbook"), "site.yml", "-e", f"log_review_now={NEXT_NOW}", "-e", f"log_review_run_kind={kind}",
             *_blocks(tmp_path, s3), *args],
            cwd=ROOT, env=_env(tmp_path, o2.url, {**S3_KEYS, **(extra_env or {})}),
            capture_output=True, text=True, timeout=300, check=False,
        )  # fmt: skip


def _report(tmp_path: Path) -> str:
    return (tmp_path / "output" / "lr-20261130T220005Z" / "log-review-lr-20261130T220005Z.html").read_text(
        encoding="utf-8"
    )


@pytest.mark.spec("SGN-026")
@pytest.mark.spec("SGN-027")
@pytest.mark.spec("SGN-029")
@pytest.mark.spec("SGN-030")
def test_next_months_report_says_whether_last_months_copy_was_registered(tmp_path, s3):
    first = _next_run(tmp_path, s3)  # 등록 전: 직전 정기 실행은 있으나 기록 없음
    assert first.returncode == 0, _said(first)
    assert "전월 서명본: 없음" in _report(tmp_path) and PREV_ID in _report(tmp_path)
    _put_pdf(tmp_path)
    assert _sign(tmp_path, s3, _sha(PDF)).returncode == 0
    done = _next_run(tmp_path, s3)
    assert done.returncode == 0, _said(done)
    html = _report(tmp_path)
    assert "전월 서명본: 있음(" in html and html.count(_sha(PDF)) >= 2  # 첫 장 한 줄과 3부 6번 표
    assert "sk-fixture-only" not in _said(done)


@pytest.mark.spec("SGN-028")
def test_an_on_demand_report_never_becomes_the_baseline_of_the_signed_check(tmp_path, s3):
    s3.objects["pointer/lr-20261115T010000Z.json"] = _pointer(
        "lr-20261115T010000Z", "2026-11-15T01:00:00Z", "on_demand", "2026-11/lr-20261115T010000Z/"
    )
    done = _next_run(tmp_path, s3)
    assert done.returncode == 0, _said(done)
    assert PREV_ID in _report(tmp_path) and "lr-20261115T010000Z" not in _report(tmp_path)
    assert ("GET", "2026-11/lr-20261115T010000Z/signed/registration.json") not in s3.requests


def _pointer_gets(s3: FakeS3) -> list[str]:
    return [k for m, k in s3.requests if m == "GET" and k.startswith("pointer/") and k.endswith(".json")]


@pytest.mark.spec("SGN-027")
def test_only_the_newest_few_pointers_are_read_when_the_previous_run_is_among_them(tmp_path, s3):
    for month in range(1, 6):  # 이전 실행보다 오래된 정기 실행 5개: 읽지 않아야 한다
        rid = f"lr-2026{month:02d}01T220000Z"
        s3.objects[f"pointer/{rid}.json"] = _pointer(
            rid, f"2026-{month:02d}-01T22:00:00Z", prefix=f"2026-{month}/{rid}/"
        )
    done = _next_run(tmp_path, s3)
    assert done.returncode == 0, _said(done)
    assert PREV_ID in _report(tmp_path)
    assert len(_pointer_gets(s3)) == 3 and f"pointer/{PREV_ID}.json" in _pointer_gets(s3)


@pytest.mark.spec("SGN-027")
def test_older_pointers_are_read_only_when_the_newest_few_hold_no_scheduled_run(tmp_path, s3):
    for day in (10, 11, 12):  # 이전 정기 실행 뒤의 수시 실행 3개가 최신 3개를 채운다
        rid = f"lr-202611{day}T010000Z"
        s3.objects[f"pointer/{rid}.json"] = _pointer(rid, f"2026-11-{day}T01:00:00Z", "on_demand", f"2026-11/{rid}/")
    done = _next_run(tmp_path, s3)
    assert done.returncode == 0, _said(done)
    assert PREV_ID in _report(tmp_path)
    assert len(_pointer_gets(s3)) == 4


@pytest.mark.spec("SGN-028")
def test_the_first_scheduled_run_without_a_legacy_setting_says_baseline_not_none(tmp_path):
    s3 = FakeS3(BUCKET)
    try:
        done = _next_run(tmp_path, s3)
        assert done.returncode == 0, _said(done)
        html = _report(tmp_path)
        assert "전월 서명본: 기준 없음(첫 정기 실행)" in html and html.count("기준 없음(첫 정기 실행)") >= 2
        assert "전월 서명본: 없음" not in html
    finally:
        s3.close()


@pytest.mark.spec("SGN-028")
@pytest.mark.spec("SGN-029")
def test_the_first_scheduled_run_reads_the_legacy_archive_with_one_get(tmp_path):
    s3, legacy = FakeS3(BUCKET), FakeS3("host-audit")
    legacy_id = "ha-20261031T220000Z"
    legacy.objects[f"2026-11/{legacy_id}/signed/registration.json"] = json.dumps(
        {"schema_version": 1, "run_id": legacy_id, "review_month": "2026-10", "sha256": "d" * 64, "size": 99,
         "file_key": f"2026-11/{legacy_id}/signed/host-audit-{legacy_id}-log-review-signed.pdf",
         "registered_at": "2026-11-05T05:30:00Z"}
    ).encode()  # fmt: skip
    block = {"endpoint": legacy.url, "bucket": "host-audit", "run_id": legacy_id, "started_at": "2026-10-31T22:00:03Z"}
    try:
        done = _next_run(tmp_path, s3, "-e", json.dumps({"log_review_legacy_signed": block}), extra_env=LEGACY_KEYS)
        assert done.returncode == 0, _said(done)
        html = _report(tmp_path)
        assert "전월 서명본: 있음(" in html and html.count("d" * 64) >= 2
        assert legacy.requests == [("GET", f"2026-11/{legacy_id}/signed/registration.json")]  # GET 한 번뿐
        assert "legacy-sk-only" not in _said(done)
    finally:
        s3.close()
        legacy.close()


@pytest.mark.spec("SGN-028")
def test_the_legacy_archive_is_not_read_when_the_repository_has_its_own_pointer(tmp_path, s3):
    legacy = FakeS3("host-audit")
    block = {"endpoint": legacy.url, "bucket": "host-audit", "run_id": "ha-1", "started_at": "2026-10-31T22:00:03Z"}
    try:
        done = _next_run(tmp_path, s3, "-e", json.dumps({"log_review_legacy_signed": block}), extra_env=LEGACY_KEYS)
        assert done.returncode == 0, _said(done)
        assert legacy.requests == []
    finally:
        legacy.close()


@pytest.mark.spec("SGN-029")
@pytest.mark.spec("SGN-030")
def test_an_unexpected_storage_answer_is_a_query_failure_in_the_report_not_a_failed_run(tmp_path, s3):
    s3.errors[RECORD_KEY] = 502
    done = _next_run(tmp_path, s3)
    assert done.returncode == 0, _said(done)
    assert "조회 실패(서명본 기록 HTTP 502)" in _report(tmp_path)


@pytest.mark.spec("SGN-025")
def test_without_an_s3_block_the_signed_check_cannot_be_made(tmp_path):
    with FakeOpenObserve() as o2:
        done = subprocess.run(
            [_bin("ansible-playbook"), "site.yml", "-e", f"log_review_now={NEXT_NOW}", "-e", "log_review_run_kind=scheduled"],
            cwd=ROOT, env=_env(tmp_path, o2.url), capture_output=True, text=True, timeout=300, check=False,
        )  # fmt: skip
    assert done.returncode == 0, _said(done)
    assert "전월 서명본: 확인 안 함" in _report(tmp_path)
