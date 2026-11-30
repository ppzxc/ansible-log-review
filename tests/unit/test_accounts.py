"""1부 1~5번(계정·시간) 판정. 원본 tests/test_host_audit_log_review_accounts.py(68f1421)의 사례를 옮겼다.

보고서 모델(build_model)에 조회 결과·설정을 넣고 항목 상태·판정·표만 본다. 호스트·계정 이름은 모두 가짜다.
"""

from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import model as model_module
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period

TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"  # KST 11-01 07:00 -> 2026-10 점검
HOSTS = ("host-a", "host-b")
# 2026-10: 03(토)·04(일), 05(월, 대체공휴일), 09(금), 12(월)~16(금) 평일. 아래는 시험용 가짜 목록이다.
HOLIDAYS = {2026: ["2026-10-03", "2026-10-05", "2026-10-09"]}


@pytest.fixture(autouse=True)
def _server_part_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """장비 관리자 로그인 몫(devices.EXTENDS)은 장비 티켓이 시험한다. 여기서는 서버 몫의 상태를 그대로 본다."""
    monkeypatch.setattr(model_module, "EXTENDS", {})


def _ok(hits: list[dict[str, Any]]) -> dict[str, Any]:
    return {"ok": True, "hits": hits, "error": ""}


def _fail(error: str = "HTTP 401(인증·권한)") -> dict[str, Any]:
    return {"ok": False, "hits": [], "error": error}


def _results(
    success: Any = (), failures: Any = (), invalid: Any = (), privilege: Any = (), changes: Any = (), **override: Any
) -> dict[str, Any]:
    out = {
        "collection_hosts_daily": _ok([r for h in HOSTS for r in _daily(h)]),
        "accounts_ssh_success_hourly": _ok(list(success)),
        "accounts_ssh_failure_minutely": _ok(list(failures)),
        "accounts_ssh_invalid_user": _ok(list(invalid)),
        "accounts_privilege_hourly": _ok(list(privilege)),
        "accounts_account_change_hourly": _ok(list(changes)),
    }
    out.update(override)
    return out


def _host(
    declared: Any = ("alice",), bootstrap: str = "", agents_only: bool = False, inventory_accounts: Any = None
) -> dict[str, Any]:
    return {
        "declared": None if declared is None else list(declared),
        "bootstrap": bootstrap,
        "agents_only": agents_only,
        "inventory_accounts": inventory_accounts,
    }


def _settings(hosts: Any = None, holidays: Any = None, pii: Any = "unset", **extra: Any) -> dict[str, Any]:
    accounts = {
        "hosts": hosts if hosts is not None else {h: _host() for h in HOSTS},
        "business_hours": {"start": 8, "end": 20},
        "holidays": HOLIDAYS if holidays is None else holidays,
        "failure_threshold": 5,
        "failure_window_minutes": 10,
    }
    accounts.update(extra)
    s: dict[str, Any] = {"collection_targets": {"hosts": list(HOSTS), "devices": []}, "accounts": accounts}
    if pii != "unset":
        s["personal_info_systems"] = pii
    return s


def _model(results: Any = None, settings: Any = None) -> dict[str, Any]:
    meta = {
        "run_id": "lr-x",
        "run_kind": "scheduled",
        "started_at": STARTED,
        "generated_at": STARTED,
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": settings if settings is not None else _settings(),
    }
    return build_model(results if results is not None else _results(), meta)


def _item(model: dict[str, Any], no: int) -> dict[str, Any]:
    return next(i for i in model["part1"] if i["no"] == no)


def _col(item: dict[str, Any], name: str) -> list[Any]:
    return [r[item["columns"].index(name)] for r in item["rows"]]


def _login(host: str, user: str, hour: str, logins: int = 1) -> dict[str, Any]:
    return {"host": host, "user": user, "hour": hour, "logins": logins}


# ------------------------------------------------------------------ 1번 등록 계정 밖 로그인 성공


@pytest.mark.spec("ACC-001")
def test_item1_logins_by_declared_accounts_bootstrap_and_root_are_no_finding():
    hosts = {"host-a": _host(declared=("alice",), bootstrap="boot"), "host-b": _host(declared=("alice",))}
    m = _model(
        _results(
            success=[
                _login("host-a", "alice", "2026-10-12 10"),
                _login("host-a", "boot", "2026-10-12 10"),
                _login("host-b", "root", "2026-10-12 11"),
            ]
        ),
        _settings(hosts=hosts),
    )
    i = _item(m, 1)
    assert i["status"] == "auto" and i["verdict"] == "이상 없음" and i["rows"] == []


@pytest.mark.spec("ACC-001")
def test_item1_a_successful_login_by_an_account_outside_the_registered_list_is_a_finding():
    m = _model(
        _results(
            success=[
                _login("host-a", "mallory", "2026-10-12 10", 2),
                _login("host-a", "mallory", "2026-10-13 09"),
                _login("host-b", "alice", "2026-10-12 10"),
            ]
        )
    )
    i = _item(m, 1)
    assert i["status"] == "auto" and i["verdict"] == "확인 필요"
    assert _col(i, "호스트") == ["host-a"] and _col(i, "계정") == ["mallory"] and _col(i, "로그인 수") == [3]


@pytest.mark.spec("ACC-001")
def test_item1_the_bootstrap_account_is_allowed_only_on_its_own_host():
    hosts = {"host-a": _host(bootstrap="boot"), "host-b": _host()}
    m = _model(_results(success=[_login("host-b", "boot", "2026-10-12 10")]), _settings(hosts=hosts))
    assert _col(_item(m, 1), "계정") == ["boot"]


@pytest.mark.spec("ACC-002")
def test_item1_agents_only_hosts_use_the_allowed_accounts_of_the_reference_document():
    hosts = {"host-a": _host(declared=(), agents_only=True, inventory_accounts=["legacy"]), "host-b": _host()}
    m = _model(
        _results(success=[_login("host-a", "legacy", "2026-10-12 10"), _login("host-a", "alice", "2026-10-12 10")]),
        _settings(hosts=hosts),
    )
    assert _col(_item(m, 1), "계정") == ["alice"]


@pytest.mark.spec("ACC-003")
def test_item1_a_host_without_registered_accounts_is_partial_with_a_reason_and_never_root_only():
    hosts = {"host-a": _host(declared=(), agents_only=True, inventory_accounts=None), "host-b": _host()}
    m = _model(
        _results(success=[_login("host-a", "anyone", "2026-10-12 10"), _login("host-z", "alice", "2026-10-12 10")]),
        _settings(hosts=hosts),
    )
    i = _item(m, 1)
    assert i["status"] == "partial" and i["status_label"] == "일부 자동(등록 계정 미선언: host-a, host-z)"
    assert i["verdict"] == "확인 필요"
    notes = dict(zip(_col(i, "호스트"), _col(i, "비고"), strict=True))
    assert "등록된 관리 계정 목록 없음" in notes["host-a"] and "등록된 관리 계정 목록 없음" in notes["host-z"]


@pytest.mark.spec("ACC-003")
def test_item1_an_undeclared_target_host_makes_it_partial_even_without_logins():
    hosts = {"host-a": _host(declared=None), "host-b": _host()}
    i = _item(_model(_results(), _settings(hosts=hosts)), 1)
    assert i["status_label"] == "일부 자동(등록 계정 미선언: host-a)" and i["verdict"] == "확인 필요"


def test_item1_invalid_user_attempts_are_a_separate_statistic_not_a_finding():
    invalid = [
        {"host": "host-a", "attempts": 120, "users": 30, "sources": 4},
        {"host": "host-b", "attempts": 5, "users": 2, "sources": 1},
    ]
    i = _item(_model(_results(invalid=invalid)), 1)
    assert i["verdict"] == "이상 없음" and i["rows"] == []
    assert "서버에 없는 계정으로 시도한 로그인 125건" in i["summary"] and "호스트 2대" in i["summary"]


def test_item1_a_failed_success_query_is_query_failure():
    i = _item(_model(_results(accounts_ssh_success_hourly=_fail())), 1)
    assert i["status_label"] == "조회 실패(HTTP 401(인증·권한))" and i["verdict"] == ""


def test_item1_states_the_registered_account_rule_as_its_criterion():
    i = _item(_model(), 1)
    assert "root" in i["criterion"] and "초기 접속용" in i["criterion"] and i["method"]


OCT = [f"2026-10-{d:02d}" for d in range(1, 32)]


def _daily(host: str) -> list[dict[str, Any]]:
    return [{"name": host, "day": d, "records": 3} for d in OCT]


@pytest.mark.spec("ACC-014")
def test_a_host_with_a_collection_gap_is_shown_on_the_item_and_never_judged_ok():
    res = _results(collection_hosts_daily=_ok(_daily("host-a")))  # host-b는 전월 로그 없음
    i = _item(_model(res), 1)
    assert i["status"] == "partial" and i["verdict"] == "확인 필요"
    assert _col(i, "호스트") == ["host-b"] and "로그가 없는 날" in _col(i, "비고")[0]
    assert "로그가 없는 날이 있는 호스트 1대(host-b)" in i["summary"]
    assert "로그가 없는 날이 있는 호스트 1대(host-b)" in _item(_model(res), 5)["summary"]


@pytest.mark.spec("ACC-014")
def test_when_the_collection_gap_is_unknown_the_item_does_not_say_ok():
    i = _item(_model(_results(collection_hosts_daily=_fail())), 1)
    assert i["status"] == "partial" and i["verdict"] == "확인 필요"
    assert "로그가 없는 날을 확인하지 못함" in i["summary"]


@pytest.mark.spec("ACC-012")
def test_no_real_holiday_dates_are_stored_in_the_role_defaults():
    import re
    from pathlib import Path

    import yaml

    path = (
        Path(__file__).resolve().parents[2]
        / "collections/ansible_collections/ppzxc/log_review/roles/report/defaults/main.yml"
    )
    text = path.read_text(encoding="utf-8")
    assert yaml.safe_load(text)["log_review_holidays"] == {}
    assert not re.search(r"\d{4}-\d{2}-\d{2}", re.sub(r"(?m)^\s*#.*$", "", text))


# ------------------------------------------------------------------ 개인정보처리시스템·수집 공백(1~4번 공통)


@pytest.mark.spec("ACC-009")
def test_personal_information_systems_are_marked_on_rows_or_unset_when_not_given():
    res = _results(success=[_login("host-a", "mallory", "2026-10-12 10"), _login("host-b", "eve", "2026-10-12 10")])
    unset = _item(_model(res), 1)
    assert _col(unset, "개인정보처리시스템") == ["미지정", "미지정"]
    assert "개인정보처리시스템 표시: 미지정" in unset["summary"]
    marked = _item(_model(res, _settings(pii=["host-b"])), 1)
    assert _col(marked, "개인정보처리시스템") == ["아니오", "예"]
    assert "개인정보처리시스템에 해당하는 행 1건" in marked["summary"]
