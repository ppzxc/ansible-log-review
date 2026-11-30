"""점검 기간·실행 ID 계산(원본 tests/test_host_audit_log_review.py의 기간 사례를 옮겼다). 시각은 주입한다."""

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import (
    DEFAULT_RUN_KIND,
    RUN_KINDS,
    review_period,
    run_id,
)

TZ = "Asia/Seoul"


@pytest.mark.spec("RUN-005")
def test_the_scheduled_run_on_the_first_at_07_kst_reviews_the_whole_previous_month():
    p = review_period("2026-10-31T22:00:05Z", TZ)  # KST 11-01 07:00
    assert p["month"] == "2026-10"
    assert p["label"] == "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)"
    assert p["start_us"] == 1790780400 * 1000000  # 2026-10-01T00:00+09:00
    assert p["end_us"] == 1793458800 * 1000000  # 2026-11-01T00:00+09:00 (끝은 포함하지 않는다)
    assert p["utc_offset"] == "+09:00"
    assert p["days"][0] == "2026-10-01" and p["days"][-1] == "2026-10-31" and len(p["days"]) == 31


@pytest.mark.spec("RUN-005")
def test_the_month_is_the_kst_month_not_the_utc_month():
    # UTC로는 아직 11월 30일이지만 KST로는 12월 1일이다 -> 11월을 점검한다
    assert review_period("2026-11-30T15:00:00Z", TZ)["month"] == "2026-11"
    # UTC 11-30 14:59:59는 KST 11-30 23:59:59 -> 10월을 점검한다
    assert review_period("2026-11-30T14:59:59Z", TZ)["month"] == "2026-10"


@pytest.mark.spec("RUN-005")
def test_january_reviews_december_of_the_previous_year():
    jan = review_period("2027-01-05T01:00:00Z", TZ)
    assert jan["month"] == "2026-12"
    assert jan["label"].startswith("2026-12-01 00:00 ~ 2026-12-31 24:00")
    assert jan["end_us"] == 1798729200 * 1000000  # 2027-01-01T00:00+09:00


@pytest.mark.spec("RUN-005")
def test_new_year_boundary_in_kst_is_still_december_in_utc():
    # UTC 2026-12-31T15:00:00Z = KST 2027-01-01 00:00 -> 2026-12를 점검한다
    assert review_period("2026-12-31T15:00:00Z", TZ)["month"] == "2026-12"
    assert review_period("2026-12-31T14:59:59Z", TZ)["month"] == "2026-11"


@pytest.mark.spec("RUN-005")
def test_leap_february_has_29_days_and_ordinary_february_28():
    assert len(review_period("2028-03-01T00:00:00Z", TZ)["days"]) == 29
    assert len(review_period("2027-03-01T00:00:00Z", TZ)["days"]) == 28


def test_a_malformed_start_time_is_an_error_not_a_silent_period():
    with pytest.raises(ValueError, match="형식"):
        review_period("not-a-time", TZ)


@pytest.mark.spec("RUN-006")
def test_the_run_id_is_lr_and_the_utc_start_time():
    assert run_id("2026-10-31T22:00:05Z") == "lr-20261031T220005Z"


def test_a_malformed_start_time_has_no_run_id():
    with pytest.raises(ValueError, match="형식"):
        run_id("2026-10-31")


@pytest.mark.spec("RUN-007")
def test_the_run_kind_defaults_to_on_demand_and_accepts_scheduled():
    assert DEFAULT_RUN_KIND == "on_demand"
    assert set(RUN_KINDS) == {"on_demand", "scheduled"}
