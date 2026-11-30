"""전달(보관·정기 실행 포인터·별도 메일·재발송·보존 정리) E2E: 실제 ``ansible-playbook``을 가짜 OpenObserve·S3·SMTP로 돈다.

S3 키·SMTP 비밀번호는 환경 변수로만 준다. 설정 블록(``log_review_s3``, ``log_review_mail``)은 ``-e @파일``로 넘긴다.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import json
import os
import shutil
import subprocess
import sys
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest

from tests.fakes.fake_openobserve import FakeOpenObserve
from tests.fakes.fake_s3 import FakeS3
from tests.fakes.fake_smtp import FakeSmtp, fake_smtp

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-10-31T22:00:05Z"  # KST 2026-11-01 07:00 -> 2026-10를 점검한다
RUN_ID = "lr-20261031T220005Z"
PREFIX = f"2026-11/{RUN_ID}/"
REPORT = f"log-review-{RUN_ID}.html"
S3_KEYS = {"LOG_REVIEW_S3_ACCESS_KEY": "ak-fixture", "LOG_REVIEW_S3_SECRET_KEY": "sk-fixture-only"}


def _bin(name: str) -> str:
    return shutil.which(name) or str(Path(sys.executable).parent / name)


def _env(tmp_path: Path, url: str | None, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOG_REVIEW_")}
    env["LOG_REVIEW_OUTPUT_ROOT"] = str(tmp_path / "output")
    if url:
        env.update(
            LOG_REVIEW_OPENOBSERVE_URL=url,
            LOG_REVIEW_OPENOBSERVE_ORG="acme",
            LOG_REVIEW_OPENOBSERVE_USERNAME="reader-fixture",
            LOG_REVIEW_OPENOBSERVE_PASSWORD="p4ss-fixture-only",
        )
    env.update(extra_env or {})
    return env


def _blocks(tmp_path: Path, s3: FakeS3 | None, smtp: FakeSmtp | None, **more: Any) -> list[str]:
    blocks: dict[str, Any] = dict(more)
    if s3:
        blocks["log_review_s3"] = {"endpoint": s3.url, "bucket": s3.bucket}
    if smtp:
        blocks["log_review_mail"] = {
            "host": "127.0.0.1",
            "port": smtp.port,
            "secure": "never",
            "from": "log-review@example.com",
            "to": ["inspector@example.com", "approver@example.com"],
        }
    path = tmp_path / "blocks.json"
    path.write_text(json.dumps(blocks), encoding="utf-8")
    return ["-e", f"@{path}"]


def _site(
    tmp_path: Path, url: str | None, *args: str, now: str = NOW, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_bin("ansible-playbook"), "site.yml", "-e", f"log_review_now={now}", *args],
        cwd=ROOT, env=_env(tmp_path, url, extra_env), capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip


def _resend(
    tmp_path: Path, run_id: str, *args: str, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_bin("ansible-playbook"), "playbooks/resend_report.yml", "-e", f"log_review_resend_run_id={run_id}", *args],
        cwd=ROOT, env=_env(tmp_path, None, extra_env), capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _mail(raw: bytes) -> tuple[EmailMessage, str, list[tuple[str, bytes]]]:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    assert isinstance(msg, EmailMessage)
    body = msg.get_body(preferencelist=("html", "plain"))
    text = body.get_content() if body else ""
    attachments = [(a.get_filename() or "", a.get_content()) for a in msg.iter_attachments()]
    return msg, text, [(n, c if isinstance(c, bytes) else c.encode()) for n, c in attachments]


def _run_dir(tmp_path: Path) -> Path:
    return tmp_path / "output" / RUN_ID


@pytest.mark.spec("DLV-004")
@pytest.mark.spec("DLV-002")
def test_without_s3_and_mail_blocks_the_run_is_kept_locally_and_succeeds(tmp_path):
    with FakeOpenObserve() as o2:
        done = _site(tmp_path, o2.url)
    assert done.returncode == 0, done.stdout + done.stderr
    summary = json.loads((_run_dir(tmp_path) / "run.json").read_text(encoding="utf-8"))
    report = (_run_dir(tmp_path) / REPORT).read_bytes()
    assert summary["state"] == "ok" and summary["report"]["sha256"] == _sha(report)
    assert summary["run_id"] == RUN_ID and summary["period"].startswith("2026-10-01")
    assert not (_run_dir(tmp_path) / "failed.json").exists()


@pytest.mark.spec("STO-008")
@pytest.mark.spec("STO-007")
@pytest.mark.spec("STO-011")
def test_only_a_scheduled_run_gets_the_local_pointer(tmp_path):
    with FakeOpenObserve() as o2:
        assert _site(tmp_path, o2.url).returncode == 0
        assert not (tmp_path / "output" / "pointer").exists()
        done = _site(tmp_path, o2.url, "-e", "log_review_run_kind=scheduled", now="2026-11-30T22:00:05Z")
    assert done.returncode == 0, done.stdout + done.stderr
    pointer = json.loads((tmp_path / "output" / "pointer" / "lr-20261130T220005Z.json").read_text(encoding="utf-8"))
    assert pointer["run_kind"] == "scheduled" and pointer["prefix"] == "lr-20261130T220005Z/"
    assert [p.name for p in (tmp_path / "output" / "pointer").iterdir()] == ["lr-20261130T220005Z.json"]


@pytest.mark.spec("STO-004")
@pytest.mark.spec("STO-005")
@pytest.mark.spec("STO-001")
@pytest.mark.spec("STO-002")
@pytest.mark.spec("STO-003")
@pytest.mark.spec("STO-006")
def test_the_s3_block_uploads_report_and_summary_under_month_and_run_id_and_points_only_scheduled_runs(tmp_path):
    s3 = FakeS3("log-review")
    try:
        with FakeOpenObserve() as o2:
            args = _blocks(tmp_path, s3, None)
            on_demand = _site(tmp_path, o2.url, *args, extra_env=S3_KEYS)
            assert on_demand.returncode == 0, on_demand.stdout + on_demand.stderr
            assert sorted(s3.objects) == [PREFIX + REPORT, PREFIX + "run.json"]
            assert s3.objects[PREFIX + REPORT] == (_run_dir(tmp_path) / REPORT).read_bytes()
            assert not any(k.startswith("pointer/") for k in s3.objects)
            sched = _site(tmp_path, o2.url, *args, "-e", "log_review_run_kind=scheduled",
                          now="2026-11-30T22:00:05Z", extra_env=S3_KEYS)  # fmt: skip
            assert sched.returncode == 0, sched.stdout + sched.stderr
        pointer = json.loads(s3.objects["pointer/lr-20261130T220005Z.json"])
        assert pointer["prefix"] == "2026-12/lr-20261130T220005Z/"
        assert not (tmp_path / "output" / "pointer").exists()  # S3가 있으면 포인터는 S3에만
        assert "sk-fixture-only" not in on_demand.stdout + on_demand.stderr
    finally:
        s3.close()


@pytest.mark.spec("MAI-001")
@pytest.mark.spec("MAI-006")
@pytest.mark.spec("MAI-002")
@pytest.mark.spec("MAI-003")
@pytest.mark.spec("MAI-004")
@pytest.mark.spec("MAI-005")
@pytest.mark.spec("DLV-009")
def test_the_mail_has_run_id_period_sha_and_status_counts_and_the_attachment_equals_the_archive(tmp_path):
    s3 = FakeS3("log-review")
    try:
        with fake_smtp() as smtp, FakeOpenObserve() as o2:
            done = _site(tmp_path, o2.url, *_blocks(tmp_path, s3, smtp), extra_env=S3_KEYS)
            assert done.returncode == 0, done.stdout + done.stderr
            assert len(smtp.messages) == 2  # 받는 사람마다 한 통, 서로의 주소를 보지 않는다
            msg, text, attachments = _mail(smtp.messages[0])
        sha = _sha(s3.objects[PREFIX + REPORT])
        assert RUN_ID in text and "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)" in text and sha in text
        assert "자동 점검" in text and "점검 불가" in text and PREFIX in text
        assert [n for n, _ in attachments] == [REPORT] and _sha(attachments[0][1]) == sha
        assert msg["X-Log-Review-Run-Id"] == RUN_ID and msg["X-Log-Review-SHA256"] == sha
        assert "approver@example.com" not in smtp.messages[0].decode(errors="replace").split("\r\n\r\n")[0].lower()
    finally:
        s3.close()


@pytest.mark.spec("DLV-006")
def test_a_failed_search_does_not_stop_the_mail(tmp_path):
    with fake_smtp() as smtp, FakeOpenObserve(lambda _b: (503, {"error": "boom"})) as o2:
        done = _site(tmp_path, o2.url, *_blocks(tmp_path, None, smtp))
        assert done.returncode == 0, done.stdout + done.stderr
        _, text, attachments = _mail(smtp.messages[0])
    assert attachments and "조회 실패" in text


@pytest.mark.spec("DLV-005")
def test_a_failing_s3_keeps_the_report_locally_still_mails_and_ends_the_run_failed(tmp_path):
    s3 = FakeS3("log-review")
    s3.put_errors[PREFIX + REPORT] = 500
    try:
        with fake_smtp() as smtp, FakeOpenObserve() as o2:
            done = _site(tmp_path, o2.url, *_blocks(tmp_path, s3, smtp), "-e", "log_review_run_kind=scheduled",
                         extra_env=S3_KEYS)  # fmt: skip
            assert len(smtp.messages) == 2
    finally:
        s3.close()
    assert done.returncode != 0 and REPORT in done.stdout and "[s3]" in done.stdout
    assert (_run_dir(tmp_path) / REPORT).is_file() and (_run_dir(tmp_path) / "failed.json").is_file()
    assert not any(k.startswith("pointer/") for k in s3.objects)  # 끝까지 올라가지 않은 실행은 포인터가 없다


@pytest.mark.spec("DLV-005")
def test_a_configured_mail_that_cannot_be_sent_ends_the_run_failed_with_the_report_kept(tmp_path):
    with FakeOpenObserve() as o2:
        # 닫힌 포트: 메일 설정은 있는데 보낼 수 없다
        with fake_smtp() as smtp:
            port = smtp.port
        blocks = tmp_path / "blocks.json"
        blocks.write_text(json.dumps({"log_review_mail": {"host": "127.0.0.1", "port": port, "secure": "never",
                                                          "from": "a@example.com", "to": ["b@example.com"]}}))  # fmt: skip
        done = _site(tmp_path, o2.url, "-e", f"@{blocks}")
    assert done.returncode != 0 and "[mail]" in done.stdout
    assert "b@example.com" not in done.stdout + done.stderr
    assert (_run_dir(tmp_path) / REPORT).is_file()


@pytest.mark.spec("MAI-008")
@pytest.mark.spec("RPT-012")
@pytest.mark.spec("DLV-001")
@pytest.mark.spec("DLV-003")
def test_a_render_failure_sends_a_mail_without_attachment_ends_failed_and_keeps_the_directory(tmp_path):
    with fake_smtp() as smtp, FakeOpenObserve() as o2:
        done = _site(tmp_path, o2.url, *_blocks(tmp_path, None, smtp), "-e", '{"log_review_signoff_roles": 5}')
        assert len(smtp.messages) == 2
        msg, text, attachments = _mail(smtp.messages[0])
    assert done.returncode != 0 and "[report]" in done.stdout
    assert attachments == [] and "RPT-001" in text and RUN_ID in text and "작성 실패" in str(msg["Subject"])
    run = _run_dir(tmp_path)
    assert run.is_dir() and (run / "failed.json").is_file()
    assert json.loads((run / "run.json").read_text(encoding="utf-8"))["state"] == "report_failed"
    assert not (tmp_path / "output" / "pointer").exists()


@pytest.mark.spec("RSD-001")
@pytest.mark.spec("RSD-002")
@pytest.mark.spec("RSD-005")
@pytest.mark.spec("RSD-006")
@pytest.mark.spec("RSD-007")
def test_a_resend_mails_the_archived_report_again_without_searching_or_rebuilding(tmp_path):
    s3 = FakeS3("log-review")
    try:
        with fake_smtp() as smtp, FakeOpenObserve() as o2:
            args = _blocks(tmp_path, s3, smtp)
            first = _site(tmp_path, o2.url, *args, extra_env=S3_KEYS)
            assert first.returncode == 0, first.stdout + first.stderr
            before_requests, before_objects = len(o2.requests), dict(s3.objects)
            shutil.rmtree(_run_dir(tmp_path))  # 로컬 사본이 없어도 버킷의 보관본으로 보낸다
            again = _resend(tmp_path, RUN_ID, *args, extra_env=S3_KEYS)
            assert again.returncode == 0, again.stdout + again.stderr
            assert len(smtp.messages) == 4 and len(o2.requests) == before_requests
        assert s3.objects == before_objects
        first_mail, again_mail = _mail(smtp.messages[0]), _mail(smtp.messages[2])
        assert first_mail[1] == again_mail[1] and first_mail[2] == again_mail[2]
        assert first_mail[0]["Subject"] == again_mail[0]["Subject"]
        assert not _run_dir(tmp_path).exists() and [p.name for p in (tmp_path / "output").iterdir()] == []
    finally:
        s3.close()


@pytest.mark.spec("RSD-003")
@pytest.mark.spec("RSD-004")
@pytest.mark.spec("RSD-005")
def test_a_resend_from_the_local_archive_and_a_tampered_report_is_not_sent(tmp_path):
    with fake_smtp() as smtp, FakeOpenObserve() as o2:
        args = _blocks(tmp_path, None, smtp)
        assert _site(tmp_path, o2.url, *args).returncode == 0
        report = _run_dir(tmp_path) / REPORT
        mtime = report.stat().st_mtime_ns
        ok = _resend(tmp_path, RUN_ID, *args)
        assert ok.returncode == 0, ok.stdout + ok.stderr
        assert len(smtp.messages) == 4 and report.stat().st_mtime_ns == mtime
        report.write_text("tampered", encoding="utf-8")
        bad = _resend(tmp_path, RUN_ID, *args)
        assert bad.returncode != 0 and "SHA-256" in bad.stdout and len(smtp.messages) == 4


@pytest.mark.spec("RSD-004")
def test_a_resend_of_an_unknown_run_stops_without_mail(tmp_path):
    with fake_smtp() as smtp:
        done = _resend(tmp_path, "lr-20200101T000000Z", *_blocks(tmp_path, None, smtp))
        assert done.returncode != 0 and smtp.messages == []
        bad_id = _resend(tmp_path, "../etc", *_blocks(tmp_path, None, smtp))
        assert bad_id.returncode != 0 and smtp.messages == []


def _old_run(tmp_path: Path, run_id: str, *, failed: bool = False, summary: bool = True) -> Path:
    d = tmp_path / "output" / run_id
    d.mkdir(parents=True)
    (d / REPORT.replace(RUN_ID, run_id)).write_text("x", encoding="utf-8")
    if summary:
        (d / "run.json").write_text("{}", encoding="utf-8")
    if failed:
        (d / "failed.json").write_text("[]", encoding="utf-8")
    return d


@pytest.mark.spec("RET-001")
@pytest.mark.spec("RET-002")
@pytest.mark.spec("RET-003")
@pytest.mark.spec("RET-004")
def test_cleanup_removes_old_ok_runs_but_never_failed_unknown_or_recent_ones(tmp_path):
    old_ok = _old_run(tmp_path, "lr-20260101T000000Z")
    old_failed = _old_run(tmp_path, "lr-20260102T000000Z", failed=True)
    old_unknown = _old_run(tmp_path, "lr-20260103T000000Z", summary=False)
    recent = _old_run(tmp_path, "lr-20261020T000000Z")
    with FakeOpenObserve() as o2:
        done = _site(tmp_path, o2.url, "-e", "log_review_output_retention_days=30")
    assert done.returncode == 0, done.stdout + done.stderr
    assert not old_ok.exists() and old_failed.is_dir() and old_unknown.is_dir() and recent.is_dir()
    assert _run_dir(tmp_path).is_dir()


@pytest.mark.spec("RET-002")
def test_a_failed_run_keeps_its_own_directory_even_with_zero_retention_days(tmp_path):
    with fake_smtp() as smtp, FakeOpenObserve() as o2:
        _site(tmp_path, o2.url, *_blocks(tmp_path, None, smtp), "-e", '{"log_review_signoff_roles": 5}',
              "-e", "log_review_output_retention_days=0")  # fmt: skip
        later = _site(tmp_path, o2.url, "-e", "log_review_output_retention_days=0", now="2026-11-30T22:00:05Z")
    assert later.returncode == 0, later.stdout + later.stderr
    assert _run_dir(tmp_path).is_dir() and (_run_dir(tmp_path) / "failed.json").is_file()


@pytest.mark.spec("MAI-007")
def test_the_recipients_come_from_the_openbao_setting_when_the_block_has_none(tmp_path):
    blocks = tmp_path / "blocks.json"
    with fake_smtp() as smtp, FakeOpenObserve() as o2:
        blocks.write_text(
            json.dumps(
                {
                    "log_review_mail": {
                        "host": "127.0.0.1",
                        "port": smtp.port,
                        "secure": "never",
                        "from": "lr@example.com",
                    },
                    "log_review_mail_recipients": ["only-approver@example.com"],
                }
            )
        )
        done = _site(tmp_path, o2.url, "-e", f"@{blocks}")
        assert done.returncode == 0, done.stdout + done.stderr
        assert len(smtp.messages) == 1
        assert _mail(smtp.messages[0])[0]["To"] == "only-approver@example.com"
