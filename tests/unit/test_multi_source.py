"""1부 12번(짧은 시간에 한 계정이 여러 접속 위치에서 로그인) 판정. 원본 tests/test_host_audit_log_review_sources.py의 12번 사례."""

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period

pytestmark = pytest.mark.devices

TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"
# 2026-10-15 10:00:00 KST = 2026-10-15T01:00:00Z
T0 = 1792026000 * 1000000
S = 1000000

OFFICE = "203.0.113.10"
OUTSIDE = "192.0.2.77"
RELAY = "198.51.100.5"  # 관리 호스트 host-relay의 주소(인벤토리 계산)

REFERENCE = {"normal_sources": [{"address": OFFICE, "name": "사무실"}, {"address": "198.51.100.0/28", "name": "SNAT"}]}
MULTI = "part1.multi_source_login"


def _ok(hits):
    return {"ok": True, "hits": hits, "error": ""}


def _minute(user, source, first, last=None, logins=1):
    return {
        "user_name": user,
        "source_address": source,
        "first_us": first,
        "last_us": first if last is None else last,
        "logins": logins,
    }


def _model(minutes=(), reference=REFERENCE, results=None, window=120, min_sources=2):
    res = {"source_login_minutes": _ok(list(minutes))}
    res.update(results or {})
    sources = {
        "reference": reference,
        "managed_addresses": {RELAY: "host-relay"},
        "window_seconds": window,
        "min_sources": min_sources,
    }
    meta = {"run_id": "r", "started_at": STARTED, "timezone": TZ, "period": review_period(STARTED, TZ)}
    return build_model(res, {**meta, "settings": {"sources": sources}})


def _item(model):
    return next(i for i in model["part1"] if i["key"] == MULTI)


def _rows(minutes, **kw):
    item = _item(_model(minutes=minutes, **kw))
    return item, [dict(zip(item["columns"], r, strict=True)) for r in item["rows"]]


@pytest.mark.spec("RPT-011")
def test_the_same_account_from_two_sources_within_two_minutes_is_listed_and_the_boundary_is_inclusive():
    item, rows = _rows(
        [
            _minute("alice", OFFICE, T0),
            _minute("alice", OUTSIDE, T0 + 119 * S),  # 119초: 해당
            _minute("bob", OFFICE, T0),
            _minute("bob", OUTSIDE, T0 + 120 * S),  # 120초: 해당(2분 이내)
            _minute("carol", OFFICE, T0),
            _minute("carol", OUTSIDE, T0 + 121 * S),  # 121초: 아님
            _minute("dave", OFFICE, T0, T0 + 50 * S, logins=4),
            _minute("dave", OFFICE, T0 + 60 * S),  # 접속 위치 하나: 아님
        ]
    )
    # 장비 설정이 없으면 장비 몫이 점검 불가(장비 그룹 비어 있음)라 항목은 일부 자동이다
    assert item["status"] == "partial" and item["verdict"] == "확인 필요"
    assert [r["계정"] for r in rows] == ["alice", "bob"]
    assert rows[0]["접속 위치"] == "192.0.2.77, 203.0.113.10(사무실)"
    assert rows[0]["시작"] == "2026-10-15 10:00" and rows[0]["끝"] == "2026-10-15 10:01" and rows[0]["건수"] == 2


def test_no_account_with_two_sources_is_no_finding():
    item = _item(_model(minutes=[_minute("alice", OFFICE, T0), _minute("alice", OFFICE, T0 + 60 * S)]))
    assert (
        item["status_label"] == "일부 자동" and item["verdict"] == "이상 없음"
    )  # 장비 그룹 비어 있음(장비 몫 점검 불가)
    assert item["rows"] == [] and item["columns"] == []


def test_the_gap_is_measured_from_the_last_login_of_the_earlier_minute():
    # 사무실 로그인이 10:00:00~10:00:50 사이에 있었고 다른 접속 위치가 10:02:40(마지막에서 110초)에 왔다
    _, rows = _rows([_minute("alice", OFFICE, T0, T0 + 50 * S, logins=3), _minute("alice", OUTSIDE, T0 + 160 * S)])
    assert [r["계정"] for r in rows] == ["alice"]


def test_overlapping_hits_of_one_account_are_one_row_and_the_thresholds_come_from_the_settings():
    minutes = [
        _minute("alice", OFFICE, T0),
        _minute("alice", OUTSIDE, T0 + 60 * S),
        _minute("alice", RELAY, T0 + 100 * S),
    ]
    _, rows = _rows(minutes)
    assert len(rows) == 1 and rows[0]["건수"] == 3
    assert rows[0]["접속 위치"] == "192.0.2.77, 198.51.100.5(host-relay), 203.0.113.10(사무실)"
    _, rows = _rows(minutes[:2], min_sources=3)
    assert rows == []
    _, rows = _rows([_minute("alice", OFFICE, T0), _minute("alice", OUTSIDE, T0 + 200 * S)], window=300)
    assert len(rows) == 1


def test_an_ipv4_mapped_ipv6_source_counts_as_its_ipv4_address():
    mapped = "::ffff:" + OFFICE  # IPv4-mapped IPv6 표기
    _, rows = _rows([_minute("alice", mapped, T0), _minute("alice", OFFICE, T0 + 10 * S)])
    assert rows == []  # 같은 접속 위치라 해당 없음


def test_without_the_reference_document_the_item_is_a_reference_list_failure():
    references: list[object] = [None, {}, "garbage"]
    for reference in references:
        m = _model(minutes=[_minute("alice", OFFICE, T0)], reference=reference)
        item = _item(m)
        assert item["status"] == "failed" and item["status_label"] == "조회 실패(기준 목록)", reference
        assert m["errors"] == []


def test_a_reference_document_with_a_malformed_address_is_a_reference_list_failure():
    bad = {"normal_sources": [{"address": "not-an-address", "name": "x"}]}
    assert _item(_model(reference=bad))["status_label"] == "조회 실패(기준 목록)"


def test_a_failed_minute_search_is_a_query_failure_of_this_item_only():
    m = _model(results={"source_login_minutes": {"ok": False, "hits": [], "error": "결과가 조회 한도(50000행)에 닿음"}})
    assert _item(m)["status_label"] == "조회 실패(결과가 조회 한도(50000행)에 닿음)"
    assert len(m["part1"]) == 19


def test_the_model_header_collects_the_criteria_of_judged_items_only():
    m = _model(minutes=[_minute("alice", OFFICE, T0)])
    assert [(c["key"], c["criterion"]) for c in m["criteria"]] == [
        (MULTI, "같은 계정이 120초 안(경계 포함)에 접속 위치 2곳 이상에서 로그인 성공하면 확인 필요")
    ]
    assert _model(minutes=[], reference=None)["criteria"] == []


def test_the_item_states_its_method():
    item = _item(_model(minutes=[_minute("alice", OFFICE, T0)]))
    assert "로그인 성공 기록" in item["method"]


@pytest.mark.spec("STA-009")
def test_a_host_in_the_collection_gap_makes_the_item_partial_not_a_plain_no_finding():
    days = [{"name": "host-a", "day": f"2026-10-{d:02d}", "records": 1} for d in range(1, 32)]  # host-b: 전월 로그 없음
    results = {
        "source_login_minutes": _ok([]),
        "collection_hosts_daily": _ok(days),
        "collection_switch_daily": _ok([]),
        "collection_fortigate_daily": _ok([]),
    }
    settings = {
        "sources": {"reference": REFERENCE},
        "collection_targets": {"hosts": ["host-a", "host-b"], "devices": []},
    }
    meta = {
        "run_id": "r",
        "started_at": STARTED,
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": settings,
    }
    item = _item(build_model(results, meta))
    assert (item["status"], item["verdict"]) == ("partial", "이상 없음")
    assert "host-b" in item["summary"] and "host-a" not in item["summary"]
