"""1부 1~5번 플레이북 경계(E2E): 인벤토리 변수에서 등록 계정·업무시간·휴일을 읽어 가짜 OpenObserve 응답을 판정한다."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.fakes.fake_openbao import ROLE_ID, SECRET_ID, FakeOpenBao
from tests.fakes.fake_openobserve import FakeOpenObserve, ok_hits

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-10-31T22:00:05Z"
RUN_ID = "lr-20261031T220005Z"


def _hits(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    sql = body["query"]["sql"]
    if "event_outcome = 'success'" in sql and "user_name AS user" in sql:
        rows = [("host-a", "alice"), ("host-a", "mallory"), ("host-b", "anyone"), ("host-c", "root")]
        return ok_hits([{"host": h, "user": u, "hour": "2026-10-09 14", "logins": 1} for h, u in rows])
    return ok_hits([])


def _inventory(tmp_path: Path, extra_vars: dict[str, Any]) -> Path:
    inv = {
        "all": {
            "children": {
                "log_review_hosts": {
                    "hosts": {
                        "host-a": {"accounts": [{"name": "alice"}]},  # 선언 있음
                        "host-b": {},  # 선언 없음: root만 허용으로 읽지 않는다
                        "host-c": {},  # 에이전트만 설치, 기준 목록 문서에 허용 계정
                    }
                },
                "log_review_agents_only": {"hosts": {"host-c": {}}},
            },
            "vars": {
                "log_review_reference": {
                    "normal_sources": [{"address": "203.0.113.10", "name": "office"}],
                    "host_accounts": {"host-c": ["agentadmin"]},
                    "personal_info_systems": ["host-a"],
                },
                **extra_vars,
            },
        }
    }
    path = tmp_path / "inv.yml"
    path.write_text(yaml.safe_dump(inv, allow_unicode=True))
    return path


def _site(tmp_path: Path, o2_url: str, extra_vars: dict[str, Any]) -> tuple[subprocess.CompletedProcess[str], str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOG_REVIEW_")}
    env |= {"LOG_REVIEW_OUTPUT_ROOT": str(tmp_path / "output"), "LOG_REVIEW_OPENOBSERVE_URL": o2_url}
    env |= {"LOG_REVIEW_OPENOBSERVE_USERNAME": "reader", "LOG_REVIEW_OPENOBSERVE_PASSWORD": "pw"}
    pb = shutil.which("ansible-playbook") or str(Path(sys.executable).parent / "ansible-playbook")
    inv = _inventory(tmp_path, extra_vars)
    done = subprocess.run(
        [pb, "-i", str(inv), "site.yml", "-e", f"log_review_now={NOW}"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    html = tmp_path / "output" / RUN_ID / f"log-review-{RUN_ID}.html"
    return done, html.read_text(encoding="utf-8") if html.exists() else ""


@pytest.mark.spec("ACC-011")
def test_registered_accounts_come_from_inventory_variables_and_the_reference_document(tmp_path):
    with FakeOpenObserve(_hits) as o2:
        done, html = _site(tmp_path, o2.url, {"log_review_holidays": {"2026": ["2026-10-09"]}})
    assert done.returncode == 0, done.stdout + done.stderr
    item1 = html.split('data-no="1"', 1)[1].split('data-no="2"', 1)[0]
    assert "mallory" in item1  # host-a의 등록 계정 밖
    assert "<td>root</td>" not in item1  # host-c는 에이전트만 설치: 기준 목록 문서 계정과 root는 늘 허용
    assert "일부 자동(등록 계정 미선언: host-b)" in html  # 선언 없음은 root만 허용이 아니다
    assert "2026년 공휴일 1일" in html  # 휴일은 인벤토리 변수에서 온다
    assert "개인정보처리시스템" in html and ">예<" in html


@pytest.mark.spec("ACC-013")
def test_in_openbao_mode_account_names_and_holidays_come_from_the_documents(tmp_path):
    with FakeOpenObserve(_hits) as o2, FakeOpenBao(approle=True) as bao:
        store = bao.store
        store["inventory/services/openobserve"] = {"url": o2.url, "org": "acme"}
        store["inventory/config/log_review"] = {
            "normal_sources": [{"address": "203.0.113.10"}],
            "holidays": {"2026": ["2026-10-09"]},
        }
        store["inventory/assets/host-a"] = {"access": {"admin_credentials": ["ops"]}}
        store["secrets/assets/host-a/credentials/ops"] = {"username": "alice", "password": "never-in-report"}
        inv = {
            "all": {
                "children": {"log_review_hosts": {"hosts": {"host-a": {}, "host-b": {}}}},
                "vars": {"log_review_openbao": {"addr": bao.url}},
            }
        }
        path = tmp_path / "inv.yml"
        path.write_text(yaml.safe_dump(inv))
        env = {k: v for k, v in os.environ.items() if not k.startswith(("LOG_REVIEW_", "VAULT_"))}
        env |= {
            "LOG_REVIEW_OUTPUT_ROOT": str(tmp_path / "output"),
            "VAULT_ROLE_ID": ROLE_ID,
            "VAULT_SECRET_ID": SECRET_ID,
        }
        pb = shutil.which("ansible-playbook") or str(Path(sys.executable).parent / "ansible-playbook")
        done = subprocess.run(
            [pb, "-i", str(path), "site.yml", "-e", f"log_review_now={NOW}"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    assert done.returncode == 0, done.stdout + done.stderr
    html = (tmp_path / "output" / RUN_ID / f"log-review-{RUN_ID}.html").read_text(encoding="utf-8")
    item1 = html.split('data-no="1"', 1)[1].split('data-no="2"', 1)[0]
    assert "mallory" in item1 and "<td>alice</td>" not in item1  # host-a: Credential의 계정 이름 alice는 등록 계정
    assert "일부 자동(등록 계정 미선언: host-b, host-c)" in html  # host-b: Asset 문서 없음, host-c: 대상 밖
    assert "2026년 공휴일 1일" in html and "never-in-report" not in html


@pytest.mark.spec("ACC-012")
def test_without_a_holiday_setting_the_report_says_the_list_is_missing(tmp_path):
    with FakeOpenObserve(_hits) as o2:
        done, html = _site(tmp_path, o2.url, {})
    assert done.returncode == 0, done.stdout + done.stderr
    assert "2026년 공휴일 목록 없음" in html
