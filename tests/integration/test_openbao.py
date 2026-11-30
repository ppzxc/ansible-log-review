"""OpenBao 모드 플레이북 경계(E2E): 실제 ``ansible-playbook``을 가짜 OpenBao·가짜 OpenObserve로 돈다.

AppRole 값은 환경 변수로만 준다. 블록(``log_review_openbao``)은 인벤토리 파일로 준다.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.fakes.fake_openbao import ROLE_ID, SECRET_ID, FakeOpenBao, default_store
from tests.fakes.fake_openobserve import FakeOpenObserve

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-10-31T22:00:05Z"
RUN_ID = "lr-20261031T220005Z"
ROLE_PLAY = [
    {
        "hosts": "localhost",
        "connection": "local",
        "gather_facts": False,
        "roles": ["ppzxc.log_review.openbao"],
        "post_tasks": [
            {
                "ansible.builtin.copy": {
                    "dest": "{{ out }}",
                    "content": "{{ {'recipients': log_review_mail_recipients | default(None), 'reference': log_review_reference | default(None), 'org': log_review_openobserve | default({}) } | to_json }}",
                }
            }
        ],
    }
]


def _playbook() -> str:
    return shutil.which("ansible-playbook") or str(Path(sys.executable).parent / "ansible-playbook")


def _run(
    tmp_path: Path, block: dict[str, Any] | None, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LOG_REVIEW_", "VAULT_"))}
    env["LOG_REVIEW_OUTPUT_ROOT"] = str(tmp_path / "output")
    env.update(env_extra if env_extra is not None else {"VAULT_ROLE_ID": ROLE_ID, "VAULT_SECRET_ID": SECRET_ID})
    inv = tmp_path / "inv.yml"
    inv.write_text(yaml.safe_dump({"all": {"vars": {"log_review_openbao": block} if block is not None else {}}}))
    return subprocess.run(
        [_playbook(), "-i", str(inv), *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def _site(tmp_path: Path, block: dict[str, Any] | None, **kw: Any) -> subprocess.CompletedProcess[str]:
    return _run(tmp_path, block, "site.yml", "-e", f"log_review_now={NOW}", **kw)


def _store(o2_url: str) -> dict[str, Any]:
    store = default_store()
    store["inventory/services/openobserve"] = {"url": o2_url, "org": "acme"}
    return store


@pytest.mark.spec("BAO-003")
def test_without_the_block_openbao_is_never_called_and_local_settings_make_the_report(tmp_path):
    with FakeOpenBao(approle=True) as bao, FakeOpenObserve() as o2:
        env = {"VAULT_ADDR": bao.url, "VAULT_ROLE_ID": ROLE_ID, "VAULT_SECRET_ID": SECRET_ID}
        env |= {"LOG_REVIEW_OPENOBSERVE_URL": o2.url, "LOG_REVIEW_OPENOBSERVE_USERNAME": "local-user"}
        env |= {"LOG_REVIEW_OPENOBSERVE_PASSWORD": "local-pass"}
        done = _site(tmp_path, None, env_extra=env)
    assert done.returncode == 0, done.stdout + done.stderr
    assert bao.requests == [] and o2.requests
    assert (tmp_path / "output" / RUN_ID / f"log-review-{RUN_ID}.html").is_file()


@pytest.mark.spec("BAO-001")
@pytest.mark.spec("BAO-002")
@pytest.mark.spec("BAO-004")
def test_with_the_block_the_address_credentials_and_documents_come_from_openbao(tmp_path):
    with FakeOpenObserve() as o2, FakeOpenBao(_store(o2.url), approle=True) as bao:
        done = _site(tmp_path, {"addr": bao.url})
        basic = {r.authorization for r in o2.requests}
    assert done.returncode == 0, done.stdout + done.stderr
    assert {r.method for r in bao.requests} == {"POST", "GET"} and o2.requests
    assert {r.path for r in o2.requests} == {"/api/acme/_search"}
    assert len(basic) == 1 and next(iter(basic)).startswith("Basic ")
    assert "pw" not in done.stdout + done.stderr


@pytest.mark.spec("BAO-004")
def test_the_role_publishes_the_reference_and_the_mail_recipients(tmp_path):
    play = tmp_path / "play.yml"
    play.write_text(yaml.safe_dump(ROLE_PLAY))
    out = tmp_path / "facts.json"
    with FakeOpenBao(approle=True) as bao:
        done = _run(tmp_path, {"addr": bao.url}, str(play), "-e", f"out={out}")
    assert done.returncode == 0, done.stdout + done.stderr
    facts = json.loads(out.read_text())
    assert facts["recipients"] == ["ops@example.com"] and facts["org"]["url"] == "https://o2.example.com"
    assert facts["reference"] == default_store()["inventory/config/log_review"]


@pytest.mark.spec("BAO-005")
def test_an_invalid_config_document_fails_the_run_with_the_reason_and_searches_nothing(tmp_path):
    with FakeOpenObserve() as o2:
        store = _store(o2.url)
        store["inventory/config/log_review"] = {"normal_sources": [{"address": "secret-value-9"}]}
        with FakeOpenBao(store, approle=True) as bao:
            done = _site(tmp_path, {"addr": bao.url})
    out = done.stdout + done.stderr
    assert done.returncode != 0 and "inventory/config/log_review" in out and "secret-value-9" not in out
    assert o2.requests == [] and not (tmp_path / "output").exists()


@pytest.mark.spec("BAO-005")
def test_an_unreadable_document_fails_the_run_instead_of_an_empty_judgement(tmp_path):
    with (
        FakeOpenObserve() as o2,
        FakeOpenBao(_store(o2.url), approle=True, deny={"inventory/config/log_review"}) as bao,
    ):
        done = _site(tmp_path, {"addr": bao.url})
    assert done.returncode != 0 and "inventory/config/log_review" in done.stdout + done.stderr
    assert o2.requests == [] and not (tmp_path / "output").exists()


@pytest.mark.spec("BAO-006")
def test_approle_values_in_the_inventory_are_rejected_before_any_call(tmp_path):
    with FakeOpenBao(approle=True) as bao:
        done = _site(tmp_path, {"addr": bao.url, "secret_id": "leaky-value-7"})
    out = done.stdout + done.stderr
    assert done.returncode != 0 and "secret_id" in out and "leaky-value-7" not in out
    assert bao.requests == []


@pytest.mark.spec("BAO-006")
def test_the_login_needs_the_environment_variables(tmp_path):
    with FakeOpenBao(approle=True) as bao:
        done = _site(tmp_path, {"addr": bao.url}, env_extra={})
    assert done.returncode != 0 and "VAULT_ROLE_ID" in done.stdout + done.stderr
    assert bao.requests == []


@pytest.mark.spec("BAO-007")
def test_every_task_that_handles_openbao_responses_or_credentials_is_no_log():
    tasks = yaml.safe_load(
        (ROOT / "collections/ansible_collections/ppzxc/log_review/roles/openbao/tasks/main.yml").read_text()
    )
    steps = [s for t in tasks for s in t.get("block", [t])]
    assert len(steps) == 2 and all(s.get("no_log") is True for s in steps)
