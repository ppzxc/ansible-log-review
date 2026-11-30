"""플레이북 경계(E2E): 실제 ``ansible-playbook site.yml``을 로컬 인벤토리와 가짜 OpenObserve로 돌린다.

OpenObserve 주소·조회 계정은 환경 변수로만 준다. 시각은 ``log_review_now``로 주입한다.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from tests.fakes.fake_openobserve import FakeOpenObserve, ok_hits

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-10-31T22:00:05Z"  # KST 2026-11-01 07:00 -> 2026-10를 점검한다
RUN_ID = "lr-20261031T220005Z"
T0 = 1792026000 * 1000000  # 2026-10-15 10:00:00 KST
USER, PASSWORD = "reader-fixture", "p4ss-fixture-only"


def _logins(_body: dict) -> tuple[int, dict]:
    """같은 계정이 30초 간격으로 서로 다른 접속 위치에서 로그인(12번 확인 필요)."""
    row = {"user_name": "alice", "logins": 1}
    return ok_hits(
        [
            {**row, "source_address": "203.0.113.10", "first_us": T0, "last_us": T0},
            {**row, "source_address": "192.0.2.77", "first_us": T0 + 30000000, "last_us": T0 + 30000000},
        ]
    )


def _playbook() -> str:
    return shutil.which("ansible-playbook") or str(Path(sys.executable).parent / "ansible-playbook")


def _run(
    tmp_path: Path, url: str | None, *args: str, creds: bool = True, now: str | None = NOW
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOG_REVIEW_")}
    env["LOG_REVIEW_OUTPUT_ROOT"] = str(tmp_path / "output")
    if url:
        env["LOG_REVIEW_OPENOBSERVE_URL"] = url
        env["LOG_REVIEW_OPENOBSERVE_ORG"] = "acme"
    if creds:
        env["LOG_REVIEW_OPENOBSERVE_USERNAME"] = USER
        env["LOG_REVIEW_OPENOBSERVE_PASSWORD"] = PASSWORD
    extra = ["-e", f"log_review_now={now}"] if now else []
    return subprocess.run(
        [_playbook(), "site.yml", *extra, *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def _report(tmp_path: Path, run_id: str = RUN_ID) -> str:
    return (tmp_path / "output" / run_id / f"log-review-{run_id}.html").read_text(encoding="utf-8")


@pytest.mark.spec("RUN-002")
@pytest.mark.spec("RUN-003")
@pytest.mark.spec("RUN-004")
@pytest.mark.spec("SRC-001")
@pytest.mark.spec("RPT-001")
@pytest.mark.spec("RPT-002")
def test_a_scheduled_run_writes_one_report_into_a_run_directory_and_posts_only_to_search(tmp_path):
    with FakeOpenObserve(_logins) as o2:
        done = _run(tmp_path, o2.url, "-e", "log_review_run_kind=scheduled")
    assert done.returncode == 0, done.stdout + done.stderr
    # 받은 요청 전부가 POST /api/<org>/_search다(쓰기 경로 없음). 기본 인증, 기간은 2026-10 KST.
    assert o2.requests and {(r.method, r.path) for r in o2.requests} == {("POST", "/api/acme/_search")}
    basic = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
    assert {r.authorization for r in o2.requests} == {basic}
    query = o2.requests[0].body["query"]
    assert (query["start_time"], query["end_time"]) == (1790780400 * 1000000, 1793458800 * 1000000)
    html = _report(tmp_path)
    assert "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)" in html
    assert RUN_ID in html and "scheduled" in html
    assert 'data-no="12"' in html and "확인 필요" in html and "192.0.2.77" in html
    assert PASSWORD not in html and PASSWORD not in done.stdout + done.stderr


@pytest.mark.spec("RUN-001")
def test_the_run_kind_defaults_to_on_demand(tmp_path):
    with FakeOpenObserve() as o2:
        done = _run(tmp_path, o2.url)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "on_demand" in _report(tmp_path)


@pytest.mark.spec("RUN-001")
def test_an_unsupported_run_kind_stops_before_any_search_or_report(tmp_path):
    with FakeOpenObserve() as o2:
        done = _run(tmp_path, o2.url, "-e", "log_review_run_kind=weekly")
    assert done.returncode != 0 and "log_review_run_kind" in done.stdout + done.stderr
    assert o2.requests == [] and not (tmp_path / "output").exists()


@pytest.mark.spec("RPT-003")
def test_check_mode_makes_no_report_and_calls_nothing(tmp_path):
    with FakeOpenObserve() as o2:
        done = _run(tmp_path, o2.url, "--check")
    assert done.returncode == 0, done.stdout + done.stderr
    assert o2.requests == []
    assert not (tmp_path / "output").exists()


@pytest.mark.spec("RPT-004")
def test_a_rejected_search_is_a_query_failure_of_that_item_not_a_failed_run(tmp_path):
    with FakeOpenObserve(lambda _b: (503, {"error": "boom secret-detail"})) as o2:
        done = _run(tmp_path, o2.url)
    assert done.returncode == 0, done.stdout + done.stderr
    html = _report(tmp_path)
    assert "조회 실패(HTTP 503)" in html and "secret-detail" not in html
    assert 'data-no="1"' in html  # 나머지 항목도 그대로 나온다


@pytest.mark.spec("RPT-004")
def test_an_unreachable_openobserve_still_gives_a_report(tmp_path):
    with socket.socket() as sock:  # 방금 비운 포트: 연결이 바로 거절된다
        sock.bind(("127.0.0.1", 0))
        closed = sock.getsockname()[1]
    done = _run(tmp_path, f"http://127.0.0.1:{closed}")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "조회 실패(연결 불가·시간 초과)" in _report(tmp_path)


@pytest.mark.spec("RPT-004")
def test_missing_credentials_call_nothing_and_every_search_is_a_query_failure(tmp_path):
    with FakeOpenObserve() as o2:
        done = _run(tmp_path, o2.url, creds=False)
    assert done.returncode == 0, done.stdout + done.stderr
    assert o2.requests == []
    assert "조회 실패(OpenObserve 주소·조회 계정 미설정)" in _report(tmp_path)


@pytest.mark.spec("RUN-002")
@pytest.mark.spec("RUN-004")
def test_every_run_gets_its_own_run_id_and_directory(tmp_path):
    with FakeOpenObserve() as o2:
        first = _run(tmp_path, o2.url)
        second = _run(tmp_path, o2.url, now="2026-11-30T22:00:05Z")
        live = _run(tmp_path, o2.url, now=None)
    assert first.returncode == second.returncode == live.returncode == 0
    dirs = sorted(p.name for p in (tmp_path / "output").iterdir())
    assert RUN_ID in dirs and "lr-20261130T220005Z" in dirs and len(dirs) == 3
    assert all(re.fullmatch(r"lr-\d{8}T\d{6}Z", d) for d in dirs)
    assert (tmp_path / "output" / "lr-20261130T220005Z" / "log-review-lr-20261130T220005Z.html").is_file()


def _device_inventory(tmp_path: Path, with_groups: bool = True) -> Path:
    groups = (
        """
    log_review_fortigate:
      hosts:
        fw-zz:
    log_review_switches:
      hosts:
        sw-zz:
"""
        if with_groups
        else ""
    )
    path = tmp_path / "inventory.yml"
    path.write_text(
        f"""---
all:
  children:
    log_review_hosts:
      hosts:
        host-zz:
          ansible_host: 192.0.2.10
{groups}  vars:
    log_review_reference:
      normal_sources:
        - {{address: 203.0.113.10, name: office}}
      device_admin_accounts:
        - {{device: fw-zz, accounts: [fwadmin]}}
""",
        encoding="utf-8",
    )
    return path


def _firewall_logins(body: dict) -> tuple[int, dict]:
    sql = body["query"]["sql"]
    if "fortigate-syslog" not in sql or "event_action = 'login'" not in sql:
        return ok_hits([])
    row = {
        "device": "fw-zz",
        "source": "203.0.113.10",
        "outcome": "success",
        "logins": 1,
        "first_us": T0,
        "last_us": T0,
    }
    return ok_hits(
        [
            {**row, "user": "fwadmin", "minute": "2026-10-15 10:00"},
            {**row, "user": "intruder", "minute": "2026-10-15 10:05"},
        ]
    )


@pytest.mark.spec("DEV-001")
@pytest.mark.spec("DEV-004")
def test_the_device_list_comes_from_the_inventory_groups_and_the_report_lists_the_device_sections(tmp_path):
    with FakeOpenObserve(_firewall_logins) as o2:
        done = _run(tmp_path, o2.url, "-i", str(_device_inventory(tmp_path)))
    assert done.returncode == 0, done.stdout + done.stderr
    html = _report(tmp_path)
    assert 'data-kind="fortigate"' in html and "intruder" in html and "fw-zz" in html
    assert "장비 관리자 로그인 — 스위치" in html and "점검 불가(파싱 없음)" in html
    assert 'data-no="13"' in html and "sudo" in html


@pytest.mark.spec("DEV-002")
def test_without_device_groups_the_report_says_so_instead_of_no_finding(tmp_path):
    with FakeOpenObserve() as o2:
        done = _run(tmp_path, o2.url, "-i", str(_device_inventory(tmp_path, with_groups=False)))
    assert done.returncode == 0, done.stdout + done.stderr
    assert "점검 불가(장비 그룹 비어 있음)" in _report(tmp_path)


def _daily_hosts(body: dict) -> tuple[int, dict]:
    """system_logs 일자별 조회에는 host-a 로그만 있다(10월 내내)."""
    if 'FROM "system_logs" GROUP BY' in body["query"]["sql"]:
        return ok_hits([{"name": "host-a", "day": f"2026-10-{d:02d}", "records": 5} for d in range(1, 32)])
    return ok_hits([])


@pytest.mark.spec("STA-010")
def test_the_collection_targets_come_from_the_inventory_and_a_host_added_there_enters_the_gap_check(tmp_path):
    inv = tmp_path / "hosts.yml"
    inv.write_text(
        "all:\n  children:\n    log_review_hosts:\n      hosts:\n        host-a: {}\n        host-new: {}\n",
        encoding="utf-8",
    )
    with FakeOpenObserve(_daily_hosts) as o2:
        done = _run(tmp_path, o2.url, "-i", str(inv))
    assert done.returncode == 0, done.stdout + done.stderr
    html = _report(tmp_path)
    assert "host-new" in html and "점검 기간 내내 로그 없음" in html
    assert "일부 날짜 로그 없음</td>" not in html  # 로그가 있는 host-a는 공백이 아니다


@pytest.mark.spec("STA-010")
def test_the_log_management_defaults_give_a_retention_table_without_any_configuration(tmp_path):
    with FakeOpenObserve() as o2:
        done = _run(tmp_path, o2.url)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "로그 종류 3개 중 기준 미달 0" in _report(tmp_path)
