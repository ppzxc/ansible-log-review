"""1부 2~5번(연속 실패·업무시간 외 접속·권한 변경·계정별 접속일). 원본 tests/test_host_audit_log_review_accounts.py의 사례."""

from typing import Any

import pytest

from tests.unit.test_accounts import _col, _fail, _item, _login, _model, _ok, _results, _server_part_only, _settings

__all__ = ["_server_part_only"]  # autouse fixture를 가져온다

# ------------------------------------------------------------------ 2번 로그인 연속 실패


def _fails(host: str, user: str, minutes: list[str], each: int = 1) -> list[dict[str, Any]]:
    return [{"host": host, "user": user, "minute": m, "failures": each} for m in minutes]


@pytest.mark.spec("ACC-004")
def test_item2_five_failures_within_nine_minutes_is_a_finding():
    minutes = ["2026-10-12 10:00", "2026-10-12 10:02", "2026-10-12 10:04", "2026-10-12 10:07", "2026-10-12 10:09"]
    i = _item(_model(_results(failures=_fails("host-a", "alice", minutes))), 2)
    assert i["status"] == "auto" and i["verdict"] == "확인 필요"
    assert _col(i, "계정") == ["alice"] and _col(i, "10분 내 최대 실패") == [5]
    assert _col(i, "처음 시각(KST)") == ["2026-10-12 10:00"]


@pytest.mark.spec("ACC-004")
def test_item2_five_failures_spread_over_eleven_minutes_is_not_a_finding():
    minutes = ["2026-10-12 10:00", "2026-10-12 10:03", "2026-10-12 10:06", "2026-10-12 10:09", "2026-10-12 10:11"]
    i = _item(_model(_results(failures=_fails("host-a", "alice", minutes))), 2)
    assert i["verdict"] == "이상 없음" and i["rows"] == []


@pytest.mark.spec("ACC-004")
def test_item2_four_failures_is_below_the_threshold_and_five_reaches_it():
    four = _item(_model(_results(failures=_fails("host-a", "alice", ["2026-10-12 10:00"], each=4))), 2)
    five = _item(_model(_results(failures=_fails("host-a", "alice", ["2026-10-12 10:00"], each=5))), 2)
    assert four["rows"] == [] and five["verdict"] == "확인 필요"


def test_item2_failures_count_per_account_and_host_separately():
    res = _results(
        failures=_fails("host-a", "alice", ["2026-10-12 10:00"], each=3)
        + _fails("host-b", "alice", ["2026-10-12 10:01"], each=3)
        + _fails("host-a", "bob", ["2026-10-12 10:02"], each=3)
    )
    assert _item(_model(res), 2)["rows"] == []


@pytest.mark.spec("ACC-008")
def test_item2_states_the_threshold_from_the_settings_and_fails_on_query_failure():
    i = _item(_model(_results(), _settings(failure_threshold=7, failure_window_minutes=15)), 2)
    assert "15분" in i["criterion"] and "7회" in i["criterion"]
    assert _item(_model(_results(accounts_ssh_failure_minutely=_fail("연결 불가·시간 초과"))), 2)["status"] == "failed"


# ------------------------------------------------------------------ 3번 업무시간 외 접속


@pytest.mark.spec("ACC-005")
def test_item3_a_login_at_19_59_on_a_weekday_is_business_hours_and_20_00_is_not():
    inside = _item(_model(_results(success=[_login("host-a", "alice", "2026-10-12 19")])), 3)
    outside = _item(_model(_results(success=[_login("host-a", "alice", "2026-10-12 20")])), 3)
    assert inside["status"] == "auto" and inside["verdict"] == "이상 없음" and inside["rows"] == []
    assert outside["verdict"] == "확인 필요" and _col(outside, "구분") == ["야간"]


@pytest.mark.spec("ACC-005")
def test_item3_the_business_day_starts_at_08_00():
    early = _item(_model(_results(success=[_login("host-a", "alice", "2026-10-12 07")])), 3)
    start = _item(_model(_results(success=[_login("host-a", "alice", "2026-10-12 08")])), 3)
    assert _col(early, "구분") == ["야간"] and start["rows"] == []


@pytest.mark.spec("ACC-005")
def test_item3_weekends_and_listed_holidays_are_off_hours_all_day():
    res = _results(
        success=[
            _login("host-a", "alice", "2026-10-03 10"),
            _login("host-a", "bob", "2026-10-04 11"),
            _login("host-b", "alice", "2026-10-09 14", 2),
            _login("host-b", "bob", "2026-10-13 14"),
        ]
    )
    i = _item(_model(res), 3)
    assert list(zip(_col(i, "호스트"), _col(i, "계정"), _col(i, "구분"), _col(i, "접속 수"), strict=True)) == [
        ("host-a", "alice", "주말", 1),
        ("host-a", "bob", "주말", 1),
        ("host-b", "alice", "공휴일", 2),
    ]
    assert "10-09 14시" in _col(i, "일시(KST)")[2]


@pytest.mark.spec("ACC-006")
def test_item3_a_year_without_a_holiday_list_says_so_and_judges_only_weekends_and_nights():
    res = _results(success=[_login("host-a", "alice", "2026-10-09 14")])
    i = _item(_model(res, _settings(holidays={2025: ["2025-10-09"]})), 3)
    assert i["status"] == "partial" and i["rows"] == []
    assert "공휴일 목록 없음" in i["criterion"]


@pytest.mark.spec("ACC-006")
def test_item3_an_empty_holiday_list_for_the_year_is_a_list_not_a_missing_one():
    i = _item(_model(_results(), _settings(holidays={"2026": []})), 3)
    assert i["status"] == "auto" and "공휴일 목록 없음" not in i["criterion"]


@pytest.mark.spec("ACC-006")
def test_item3_without_any_holiday_setting_the_list_is_missing_not_empty():
    s = _settings()
    del s["accounts"]["holidays"]
    assert _item(_model(_results(), s), 3)["status"] == "partial"


@pytest.mark.spec("ACC-008")
def test_item3_business_hours_must_be_whole_hours_or_the_item_is_a_judge_error():
    ok = _item(_model(_results(), _settings(business_hours={"start": "09:00", "end": "18"})), 3)
    assert "평일 09:00~18:00 KST" in ok["criterion"]
    m = _model(_results(), _settings(business_hours={"start": "08:30", "end": 20}))
    assert _item(m, 3)["status"] == "failed" and any(e.startswith("part1.off_hours_login") for e in m["errors"])


@pytest.mark.spec("ACC-008")
def test_item3_the_criterion_states_the_business_hours_and_the_holiday_count():
    i = _item(_model(), 3)
    assert "평일 08:00~20:00 KST" in i["criterion"] and "2026년 공휴일 3일" in i["criterion"]


# ------------------------------------------------------------------ 4번 업무시간 외 sudo·su·계정·권한 변경


def _priv(host: str, user: str, action: str, hour: str, runs: int = 1, automation: int = 0) -> dict[str, Any]:
    return {"host": host, "user": user, "action": action, "hour": hour, "runs": runs, "automation": automation}


def _change(host: str, kind: str, actor: str, hour: str, changes: int = 1) -> dict[str, Any]:
    return {"host": host, "kind": kind, "actor": actor, "hour": hour, "changes": changes}


@pytest.mark.spec("ACC-007")
def test_item4_sudo_su_and_account_changes_outside_business_hours_are_listed():
    res = _results(
        privilege=[
            _priv("host-a", "alice", "sudo", "2026-10-12 21", 3),
            _priv("host-a", "alice", "su", "2026-10-12 19"),
            _priv("host-b", "bob", "su", "2026-10-04 10"),
        ],
        changes=[_change("host-b", "ADD_USER", "alice", "2026-10-09 15")],
    )
    i = _item(_model(res), 4)
    assert i["status"] == "auto" and i["verdict"] == "확인 필요"
    cols = (_col(i, "호스트"), _col(i, "계정"), _col(i, "종류"), _col(i, "구분"), _col(i, "건수"))
    assert list(zip(*cols, strict=True)) == [
        ("host-a", "alice", "sudo", "야간", 3),
        ("host-b", "alice", "계정 변경 ADD_USER", "공휴일", 1),
        ("host-b", "bob", "su", "주말", 1),
    ]


@pytest.mark.spec("ACC-007")
def test_item4_automation_sudo_is_counted_apart_and_alone_is_not_a_finding():
    res = _results(privilege=[_priv("host-a", "deploy", "sudo", "2026-10-12 23", 40, automation=40)])
    i = _item(_model(res), 4)
    assert i["verdict"] == "이상 없음"
    assert _col(i, "자동화(Ansible)") == [40] and _col(i, "건수") == [40]


def test_item4_business_hours_only_activity_is_no_finding():
    res = _results(
        privilege=[_priv("host-a", "alice", "sudo", "2026-10-12 08", 9)],
        changes=[_change("host-a", "USER_MGMT", "alice", "2026-10-12 19")],
    )
    i = _item(_model(res), 4)
    assert i["verdict"] == "이상 없음" and i["rows"] == []


def test_item4_either_query_failing_is_query_failure():
    assert _item(_model(_results(accounts_account_change_hourly=_fail())), 4)["status"] == "failed"
    assert _item(_model(_results(accounts_privilege_hourly=_fail())), 4)["status"] == "failed"


def test_account_change_query_filters_by_audit_type_not_body_like():
    """한 달 범위에서 본문 LIKE는 프록시 쓰기 제한(30초)을 넘긴다. 종류는 audit_type 필드로 거른다."""
    from ansible_collections.ppzxc.log_review.plugins.module_utils.accounts import QUERIES

    sql = QUERIES["part1.off_hours_privilege"][1]["sql"]
    where = sql.split("WHERE", 1)[1].split("GROUP BY", 1)[0]
    assert "audit_type IN (" in where and "'USER_MGMT'" in where and "'ACCT_UNLOCK'" in where
    assert "body LIKE 'type=" not in where


# ------------------------------------------------------------------ 5번 계정별 접속일 목록(사람 대조)


@pytest.mark.spec("ACC-010")
def test_item5_lists_login_days_per_account_for_people_to_check_against_leave_records():
    res = _results(
        success=[
            _login("host-a", "alice", "2026-10-12 10"),
            _login("host-b", "alice", "2026-10-12 21"),
            _login("host-a", "alice", "2026-10-14 09", 3),
            _login("host-b", "bob", "2026-10-13 10"),
        ]
    )
    i = _item(_model(res, _settings(pii=["host-b"])), 5)
    assert i["status"] == "manual" and i["verdict"] == "" and i["status_label"] == "사람 대조"
    assert _col(i, "계정") == ["alice", "bob"]
    assert _col(i, "접속일 수") == [2, 1]
    assert _col(i, "접속일") == [["10-12", "10-14"], ["10-13"]]
    assert _col(i, "호스트") == ["host-a, host-b", "host-b"]
    assert _col(i, "개인정보처리시스템 접속") == ["예", "예"]


def test_item5_query_failure_is_query_failure_and_gaps_are_named():
    assert _item(_model(_results(accounts_ssh_success_hourly=_fail())), 5)["status"] == "failed"
    assert _ok([])["ok"]


def test_missing_account_settings_and_results_never_raise():
    m = _model({}, {})
    assert m["errors"] == []
    assert {_item(m, n)["status"] for n in (1, 2, 3, 4, 5)} == {"failed"}
