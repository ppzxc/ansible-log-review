"""3부 1번 수집 공백(원본 tests/test_host_audit_log_review.py의 수집 공백 사례). 호스트 이름은 가명이다."""

from itertools import chain

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries

TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"
OCT = [f"2026-10-{d:02d}" for d in range(1, 32)]
GAP_ITEM = "part3.collection_gap"


def _ok(hits):
    return {"ok": True, "hits": hits, "error": ""}


def _fail(error="HTTP 502"):
    return {"ok": False, "hits": [], "error": error}


def _daily(name, days, records=3):
    return [{"name": name, "day": d, "records": records} for d in days]


def _model(hosts=("host-a", "host-b"), devices=(), hosts_daily=None, switch=None, fortigate=None):
    res = {
        "collection_hosts_daily": hosts_daily
        if hosts_daily is not None
        else _ok(list(chain.from_iterable(_daily(h, OCT) for h in hosts))),
        "collection_switch_daily": switch if switch is not None else _ok([]),
        "collection_fortigate_daily": fortigate if fortigate is not None else _ok([]),
    }
    settings = {"collection_targets": {"hosts": list(hosts), "devices": list(devices)}}
    meta = {
        "run_id": "r",
        "started_at": STARTED,
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": settings,
    }
    return build_model(res, meta)


def _gap(model):
    return next(i for i in model["part3"] if i["key"] == GAP_ITEM)


@pytest.mark.spec("STA-001")
def test_hosts_with_logs_every_day_have_no_gap():
    item = _gap(_model())
    assert (item["status"], item["verdict"]) == ("auto", "이상 없음")
    assert item["rows"] == [] and item["columns"] == []


@pytest.mark.spec("STA-001")
def test_a_host_without_any_log_in_the_month_is_a_gap_distinct_from_a_broken_one():
    hosts = _ok(_daily("host-a", OCT) + _daily("host-b", [d for d in OCT if d not in OCT[9:12] + OCT[19:20]]))
    m = _model(hosts=("host-a", "host-b", "host-c"), hosts_daily=hosts)
    item = _gap(m)
    assert item["verdict"] == "확인 필요"
    rows = {r[1]: r for r in item["rows"]}
    assert rows["host-c"] == ["호스트", "host-c", "점검 기간 내내 로그 없음", "전체", 31]
    assert rows["host-b"] == ["호스트", "host-b", "일부 날짜 로그 없음", "10-10~10-12, 10-20", 4]
    assert "host-a" not in rows


@pytest.mark.spec("STA-001")
def test_zero_record_rows_and_hosts_outside_the_targets_do_not_count():
    hosts = _ok(_daily("host-a", OCT) + _daily("host-b", OCT, records=0) + _daily("stranger", OCT))
    rows = _gap(_model(hosts_daily=hosts))["rows"]
    assert [r[1] for r in rows] == ["host-b"]


@pytest.mark.spec("STA-001")
def test_a_device_counts_as_collected_on_a_day_seen_in_either_device_stream():
    sw, fw = _ok(_daily("sw-a", OCT[:20])), _ok(_daily("sw-a", OCT[20:]) + _daily("fw-a", OCT[:30]))
    item = _gap(_model(devices=("sw-a", "fw-a"), switch=sw, fortigate=fw))
    assert [r[:3] + r[3:] for r in item["rows"]] == [["장비", "fw-a", "일부 날짜 로그 없음", "10-31", 1]]


@pytest.mark.spec("STA-002")
def test_a_failed_query_is_a_query_failure_not_no_gap_and_a_partial_result_keeps_the_gaps_found():
    assert _gap(_model(hosts_daily=_fail()))["status_label"] == "조회 실패(호스트 로그 HTTP 502)"
    item = _gap(
        _model(
            hosts=("host-a", "host-z"),
            devices=("sw-a",),
            hosts_daily=_ok(_daily("host-a", OCT)),
            switch=_fail("HTTP 403"),
        )
    )
    assert item["status"] == "failed" and item["verdict"] == ""
    assert [r[1] for r in item["rows"]] == ["host-z"]


@pytest.mark.spec("STA-002")
def test_no_collection_targets_is_unavailable_not_ok():
    assert _gap(_model(hosts=()))["status_label"] == "점검 불가(수집 대상 목록 없음)"


@pytest.mark.spec("STA-001")
def test_the_gap_item_states_its_method_and_criterion_and_the_queries_cover_the_month():
    item = _gap(_model())
    assert "날짜마다" in item["method"] and "일부 날짜 로그 없음" in item["criterion"]
    period = review_period(STARTED, TZ)
    qs = {q["name"]: q for q in build_queries(period)}
    assert {"collection_hosts_daily", "collection_switch_daily", "collection_fortigate_daily"} <= set(qs)
    assert qs["collection_hosts_daily"]["body"]["query"]["start_time"] == period["start_us"]
