"""OpenBao 설정 문서 검사와 읽기(가짜 OpenBao). 오류 사유에는 문서 경로·키 이름만 있고 값은 없다."""

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.openbao import OpenBaoError, Reader
from ansible_collections.ppzxc.log_review.plugins.module_utils.openbao_settings import (
    config_problems,
    load_account_names,
    load_log_review_targets,
    load_settings,
)

from tests.fakes.fake_openbao import ROLE_ID, SECRET_ID, FakeOpenBao, default_store

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas/openbao/inventory/config/log_review.schema.json").read_text(encoding="utf-8"))
ENV = {"VAULT_ROLE_ID": ROLE_ID, "VAULT_SECRET_ID": SECRET_ID}
GOOD: dict[str, Any] = default_store()["inventory/config/log_review"]
OK = {"normal_sources": [{"address": "203.0.113.10"}]}
BAD_DOCS = [
    {},  # normal_sources 필수
    {"normal_sources": []},
    {"normal_sources": [{"address": "not-an-ip!"}]},
    {"normal_sources": [{"address": "203.0.113.10", "extra": 1}]},
    {**OK, "unknown_key": 1},
    {**OK, "personal_info_systems": ["a", "a"]},
    {**OK, "device_admin_accounts": [{"device": "x1", "accounts": []}]},
    {**OK, "device_admin_accounts": [{"device": "ns1", "accounts": ["a", "a"]}]},
    {**OK, "internal_addresses": [{"address": "192.0.2.1"}]},
    "not a map",
    {**OK, "holidays": {"2026": ["2026-1-1"]}},
    {**OK, "holidays": {"26": ["2026-01-01"]}},
    {**OK, "holidays": {"2026": ["2026-01-01", "2026-01-01"]}},
    {**OK, "holidays": ["2026-01-01"]},
    {**OK, "host_accounts": {"host-a": ["a", "a"]}},
    {**OK, "host_accounts": {"host-a": "alice"}},
]
GOOD_ACCOUNT_DOCS = [
    {**OK, "holidays": {"2026": ["2026-01-01"], "2027": []}},
    {**OK, "host_accounts": {"host-a": ["alice"], "host-b": []}},
]


@pytest.mark.spec("BAO-005")
@pytest.mark.parametrize(
    "doc", [GOOD, {"normal_sources": [{"address": "2001:db8::1/64"}]}, *GOOD_ACCOUNT_DOCS, *BAD_DOCS]
)
def test_the_config_check_agrees_with_the_schema(doc):
    valid = jsonschema.Draft202012Validator(SCHEMA).is_valid(doc)
    assert (config_problems(doc) == []) is valid


@pytest.mark.spec("ACC-012")
@pytest.mark.parametrize("doc", GOOD_ACCOUNT_DOCS)
def test_the_reference_document_may_carry_holidays_and_per_host_allowed_accounts(doc):
    assert config_problems(doc) == []


@pytest.mark.spec("ACC-013")
def test_account_names_come_from_the_asset_declaration_and_credentials_names_only():
    store = default_store()
    store["inventory/assets/host-a"] = {
        "access": {"admin_credentials": ["ops", "audit"], "bootstrap_credential": "boot"}
    }
    store["inventory/assets/host-b"] = {"hostname": "no-access-section"}
    for cred, user in (("ops", "ops1"), ("audit", "auditor"), ("boot", "deploy")):
        store[f"secrets/assets/host-a/credentials/{cred}"] = {"username": user, "password": "never-read-out"}
    with FakeOpenBao(store, approle=True) as bao:
        names = load_account_names(Reader({"addr": bao.url}, env=ENV), ["host-a", "host-b", "host-c"])
    # 선언이 없는 호스트(access 절 없음, 문서 없음)는 빠진다: 'root만 허용'이 아니라 '선언 없음'이다.
    assert names == {"host-a": ["auditor", "deploy", "ops1"]}
    assert "never-read-out" not in str(names)


@pytest.mark.spec("ACC-013")
def test_an_unreadable_credential_fails_instead_of_dropping_the_host():
    store = default_store()
    store["inventory/assets/host-a"] = {"access": {"admin_credentials": ["ops"]}}
    store["secrets/assets/host-a/credentials/ops"] = {"username": "ops1"}
    denied = ["secrets/assets/host-a/credentials/ops"]
    with (
        FakeOpenBao(store, approle=True, deny=denied) as bao,
        pytest.raises(OpenBaoError, match="secrets/assets/host-a/credentials/ops"),
    ):
        load_account_names(Reader({"addr": bao.url}, env=ENV), ["host-a"])


@pytest.mark.spec("BAO-005")
def test_config_problems_name_the_key_but_never_the_value():
    problems = config_problems({"normal_sources": [{"address": "secret-value-9"}]})
    assert problems and all("secret-value-9" not in p for p in problems)
    assert any("normal_sources" in p for p in problems)


@pytest.mark.spec("BAO-004")
def test_the_settings_come_from_the_documents():
    with FakeOpenBao(approle=True) as bao:
        s = load_settings(Reader({"addr": bao.url}, env=ENV))
    assert s["openobserve"] == {"url": "https://o2.example.com", "org": "acme", "username": "reader", "password": "pw"}
    assert s["reference"] == GOOD and s["mail_recipients"] == ["ops@example.com"]
    assert {r.doc for r in bao.requests if r.doc} == set(default_store())


@pytest.mark.spec("BAO-005")
@pytest.mark.parametrize(
    "doc", ["inventory/config/log_review", "inventory/services/openobserve", "secrets/services/openobserve/readonly"]
)
def test_an_unreadable_or_invalid_document_fails_with_its_path(doc):
    invalid = default_store()
    invalid[doc] = {"junk": "secret-value-9"}
    missing = default_store()
    del missing[doc]
    for broken in (invalid, missing):
        with FakeOpenBao(broken, approle=True) as bao, pytest.raises(OpenBaoError) as err:
            load_settings(Reader({"addr": bao.url}, env=ENV))
        assert doc in str(err.value) and "secret-value-9" not in str(err.value)


@pytest.mark.spec("BAO-005")
def test_a_missing_mail_document_means_no_recipients_not_a_failure():
    store = default_store()
    del store["inventory/config/host_audit"]
    with FakeOpenBao(store, approle=True) as bao:
        assert load_settings(Reader({"addr": bao.url}, env=ENV))["mail_recipients"] == []


@pytest.mark.spec("BAO-005")
def test_a_denied_read_fails_instead_of_returning_empty():
    with FakeOpenBao(approle=True, deny={"inventory/config/log_review"}) as bao, pytest.raises(OpenBaoError) as err:
        load_settings(Reader({"addr": bao.url}, env=ENV))
    assert "inventory/config/log_review" in str(err.value) and "403" in str(err.value)


@pytest.mark.spec("BAO-006")
@pytest.mark.parametrize("key", ["role_id", "secret_id", "token", "VAULT_ROLE_ID"])
def test_approle_values_in_the_inventory_block_are_rejected_without_the_value(key):
    with pytest.raises(OpenBaoError) as err:
        Reader({"addr": "http://127.0.0.1:1", key: "leaky-value-7"}, env=ENV)
    assert key in str(err.value) and "leaky-value-7" not in str(err.value)


@pytest.mark.spec("BAO-006")
def test_login_needs_the_environment_variables_and_sends_nothing_without_them():
    with FakeOpenBao(approle=True) as bao, pytest.raises(OpenBaoError) as err:
        load_settings(Reader({"addr": bao.url}, env={}))
    assert "VAULT_ROLE_ID" in str(err.value) and bao.requests == []


def _with_endpoints() -> dict[str, Any]:
    store = default_store()
    store["inventory/assets/host-a/endpoints"] = {
        "ssh": {"protocol": "ssh", "address": "192.0.2.21", "port": 22, "credential": "ops"},
        "https": {"protocol": "https", "address": "host-a.example.test", "port": 443, "credential": "ops"},
    }
    return store


@pytest.mark.spec("SCE-011")
def test_the_endpoint_addresses_of_the_target_assets_are_read_and_a_missing_endpoint_document_means_none():
    with FakeOpenBao(_with_endpoints(), approle=True) as bao:
        s = load_settings(Reader({"addr": bao.url}, env=ENV), hosts=["host-a", "host-b"])
    assert s["asset_addresses"] == {"host-a": ["192.0.2.21", "host-a.example.test"]}  # host-b는 Endpoint 문서 없음
    assert {r.doc for r in bao.requests if r.doc and "assets" in r.doc} == {
        "inventory/assets/host-a/endpoints",
        "inventory/assets/host-b/endpoints",
    }


@pytest.mark.spec("SCE-011")
def test_without_target_hosts_no_asset_document_is_read():
    with FakeOpenBao(_with_endpoints(), approle=True) as bao:
        assert load_settings(Reader({"addr": bao.url}, env=ENV))["asset_addresses"] == {}
    assert not [r for r in bao.requests if r.doc and "assets" in r.doc]


@pytest.mark.spec("SCE-011")
def test_a_denied_endpoint_document_fails_instead_of_returning_no_addresses():
    deny = {"inventory/assets/host-a/endpoints"}
    with FakeOpenBao(_with_endpoints(), approle=True, deny=deny) as bao, pytest.raises(OpenBaoError) as err:
        load_settings(Reader({"addr": bao.url}, env=ENV), hosts=["host-a"])
    assert "inventory/assets/host-a/endpoints" in str(err.value) and "403" in str(err.value)


# ============================================================================
# load_log_review_targets tests - OpenBao KV의 Asset 문서에서 대상 읽기
# ============================================================================


def _with_log_review_targets() -> dict[str, Any]:
    """log_review.enabled=true 인 Asset 문서가 있는 가짜 저장소."""
    store = default_store()
    store.update(
        {
            "inventory/config/log_review_assets": {"assets": ["host-a", "host-b", "ns0001", "ns0002"]},
            # hosts (SERVER)
            "inventory/assets/host-a": {
                "type": "SERVER",
                "log_review": {"enabled": True, "group": "host"},
                "description": "App server A",
            },
            "inventory/assets/host-b": {
                "type": "SERVER",
                "log_review": {"enabled": True, "group": "host"},
                "description": "App server B",
            },
            # firewalls (FIREWALL)
            "inventory/assets/ns0001": {
                "type": "FIREWALL",
                "log_review": {"enabled": True, "group": "fortigate"},
                "description": "Firewall ns0001",
            },
            "inventory/assets/ns0002": {
                "type": "FIREWALL",
                "log_review": {"enabled": True, "group": "fortigate"},
                "description": "Firewall ns0002",
            },
            # disabled asset
            "inventory/assets/host-c": {
                "type": "SERVER",
                "log_review": {"enabled": False, "group": "host"},
                "description": "Disabled server",
            },
            # no log_review field - should be ignored
            "inventory/assets/host-d": {"type": "SERVER", "description": "No log_review field"},
        }
    )
    return store


def test_load_log_review_targets_reads_enabled_assets_from_openbao():
    """log_review.enabled=true 인 Asset을 그룹별로 분류한다."""
    with FakeOpenBao(_with_log_review_targets(), approle=True) as bao:
        targets = load_log_review_targets(Reader({"addr": bao.url}, env=ENV))

    # hosts: host-a, host-b (type=SERVER, group=host)
    assert sorted(targets["hosts"]) == ["host-a", "host-b"]
    # fortigate: ns0380, ns0399 (type=FIREWALL, group=fortigate)
    assert sorted(targets["fortigate"]) == ["ns0001", "ns0002"]
    # devices = hosts + fortigate
    assert sorted(targets["devices"]) == ["host-a", "host-b", "ns0001", "ns0002"]
    # switch: none
    assert targets["switch"] == []


def test_load_log_review_targets_ignores_disabled_assets():
    """log_review.enabled=false 인 Asset은 포함하지 않는다."""
    with FakeOpenBao(_with_log_review_targets(), approle=True) as bao:
        targets = load_log_review_targets(Reader({"addr": bao.url}, env=ENV))

    # host-c는 enabled=false 이므로 포함되지 않음
    assert "host-c" not in targets["hosts"]
    assert "host-c" not in targets["devices"]


def test_load_log_review_targets_ignores_assets_without_log_review_field():
    """log_review 필드가 없는 Asset은 포함하지 않는다."""
    with FakeOpenBao(_with_log_review_targets(), approle=True) as bao:
        targets = load_log_review_targets(Reader({"addr": bao.url}, env=ENV))

    # host-d는 log_review 필드가 없음
    assert "host-d" not in targets["hosts"]


def test_load_log_review_targets_returns_empty_when_no_assets_doc():
    """자산 목록 문서가 없으면 빈 목록을 반환한다."""
    store = default_store()
    # log_review_assets 문서 없이
    with FakeOpenBao(store, approle=True) as bao:
        targets = load_log_review_targets(Reader({"addr": bao.url}, env=ENV))

    assert targets == {"hosts": [], "devices": [], "fortigate": [], "switch": [], "host": []}


def test_load_log_review_targets_skips_invalid_asset_names():
    """유효하지 않은 자산 이름은 건너뛴다."""
    store = default_store()
    store.update(
        {
            "inventory/config/log_review_assets": {"assets": ["valid-host", "invalid-name!", "another-valid"]},
            "inventory/assets/valid-host": {"type": "SERVER", "log_review": {"enabled": True, "group": "host"}},
            "inventory/assets/another-valid": {"type": "SERVER", "log_review": {"enabled": True, "group": "host"}},
        }
    )
    with FakeOpenBao(store, approle=True) as bao:
        targets = load_log_review_targets(Reader({"addr": bao.url}, env=ENV))

    assert sorted(targets["hosts"]) == ["another-valid", "valid-host"]
