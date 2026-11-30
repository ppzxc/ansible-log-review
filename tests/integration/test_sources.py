"""관리 호스트 주소가 인벤토리와 OpenBao Endpoint 문서에서 오고 호스트에는 접속하지 않는다(실제 ``ansible-playbook``)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.fakes.fake_openbao import ROLE_ID, SECRET_ID, FakeOpenBao, default_store
from tests.fakes.fake_openobserve import FakeOpenObserve, ok_hits

pytestmark = pytest.mark.slow

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-10-31T22:00:05Z"
RUN_ID = "lr-20261031T220005Z"
T0 = 1792026000 * 1000000


def _logins(source: str) -> Any:
    """6·7번 조회에만 host-b로 들어온 로그인 하나를 돌려준다."""

    def respond(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if "GROUP BY host_name, user_name, source_address" not in body["query"]["sql"]:
            return ok_hits([])
        row = {"host_name": "host-b", "user_name": "ops", "source_address": source, "logins": 2}
        return ok_hits([{**row, "first_us": T0, "last_us": T0}])

    return respond


def _inventory(tmp_path: Path, hostvars: dict[str, dict[str, str]], extra: dict[str, Any]) -> Path:
    inv = tmp_path / "inv.yml"
    group = {"hosts": hostvars}
    inv.write_text(yaml.safe_dump({"all": {"children": {"log_review_hosts": group}, "vars": extra}}))
    return inv


def _run(
    tmp_path: Path, inv: Path, o2_url: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LOG_REVIEW_", "VAULT_"))}
    env |= {
        "LOG_REVIEW_OUTPUT_ROOT": str(tmp_path / "output"),
        "LOG_REVIEW_OPENOBSERVE_URL": o2_url,
        "LOG_REVIEW_OPENOBSERVE_ORG": "acme",
        "LOG_REVIEW_OPENOBSERVE_USERNAME": "reader-fixture",
        "LOG_REVIEW_OPENOBSERVE_PASSWORD": "p4ss-fixture-only",
        **(env_extra or {}),
    }
    playbook = shutil.which("ansible-playbook") or str(Path(sys.executable).parent / "ansible-playbook")
    return subprocess.run(
        [playbook, "-i", str(inv), "site.yml", "-e", f"log_review_now={NOW}"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def _item(tmp_path: Path, no: int) -> str:
    html = (tmp_path / "output" / RUN_ID / f"log-review-{RUN_ID}.html").read_text(encoding="utf-8")
    return re.search(rf'data-no="{no}".*?(?=data-no="\d+"|</body>)', html, re.S).group(0)  # type: ignore[union-attr]


@pytest.mark.spec("SCE-012")
def test_an_inventory_ip_address_makes_item_6_name_the_originating_host(tmp_path):
    inv = _inventory(
        tmp_path,
        {"host-a": {"ip": "192.0.2.10"}, "host-b": {"ansible_host": "192.0.2.11"}},
        {"log_review_reference": {"normal_sources": [{"address": "203.0.113.10", "name": "office"}]}},
    )
    with FakeOpenObserve(_logins("192.0.2.10")) as o2:
        done = _run(tmp_path, inv, o2.url)
    assert done.returncode == 0, done.stdout + done.stderr
    row = _item(tmp_path, 6)
    assert "host-a" in row and "192.0.2.10" in row and "확인 필요" in row
    assert "192.0.2.10" not in _item(tmp_path, 7)  # 관리 호스트 주소는 7번에서 뺀다


@pytest.mark.spec("SCE-012")
def test_without_a_reference_document_items_6_and_7_are_reported_as_query_failures(tmp_path):
    inv = _inventory(tmp_path, {"host-a": {"ansible_host": "192.0.2.10"}}, {})
    with FakeOpenObserve(_logins("192.0.2.10")) as o2:
        done = _run(tmp_path, inv, o2.url)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "조회 실패(기준 목록)" in _item(tmp_path, 6) and "조회 실패(기준 목록)" in _item(tmp_path, 7)


@pytest.mark.spec("SCE-013")
def test_openbao_endpoint_addresses_of_the_inventory_hosts_name_the_originating_host(tmp_path):
    store: dict[str, Any] = default_store()
    store["inventory/assets/host-a/endpoints"] = {
        "ssh": {"protocol": "ssh", "address": "192.0.2.30", "port": 22, "credential": "ops"}
    }
    with FakeOpenObserve(_logins("192.0.2.30")) as o2:
        store["inventory/services/openobserve"] = {"url": o2.url, "org": "acme"}
        with FakeOpenBao(store, approle=True) as bao:
            inv = _inventory(tmp_path, {"host-a": {}, "host-b": {}}, {"log_review_openbao": {"addr": bao.url}})
            done = _run(tmp_path, inv, o2.url, {"VAULT_ROLE_ID": ROLE_ID, "VAULT_SECRET_ID": SECRET_ID})
    assert done.returncode == 0, done.stdout + done.stderr
    # 문서의 내부 주소 대응(192.0.2.0/24 -> host-b)보다 Endpoint에서 읽은 주소가 먼저다.
    assert {r.doc for r in bao.requests if r.doc and "/assets/" in r.doc} == {
        "inventory/assets/host-a",  # 1부 1번 계정 이름(#5)
        "inventory/assets/host-a/endpoints",
        "inventory/assets/host-b",
        "inventory/assets/host-b/endpoints",
    }
    row = _item(tmp_path, 6)
    assert "192.0.2.30" in row and "host-a" in row and "확인 필요" in row
