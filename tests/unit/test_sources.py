"""1부 6·7번(출발지) 판정. 원본 tests/test_host_audit_log_review_sources.py의 6·7번과 기준 목록 사례를 옮겼다(가명 값)."""

from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period

TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"
OCT = [f"2026-10-{d:02d}" for d in range(1, 32)]
# 2026-10-15 10:00:00 KST = 2026-10-15T01:00:00Z
T0 = 1792026000 * 1000000

OFFICE = "203.0.113.10"
SNAT = "198.51.100.0/28"
OUTSIDE = "192.0.2.77"
RELAY = "198.51.100.40"  # 관리 호스트 h-relay의 내부 주소(인벤토리 ip)
NAT_ONLY = "198.51.100.90"  # 인벤토리로 계산되지 않아 문서에 둔 내부 주소(h-gw)

REFERENCE: dict[str, Any] = {
    "normal_sources": [{"address": OFFICE, "name": "사무실"}, {"address": SNAT, "name": "사무실 SNAT"}],
    "internal_addresses": [{"address": NAT_ONLY, "host": "h-gw"}],
    "personal_info_systems": ["h-db"],
}
MANAGED = {RELAY: "h-relay"}
RELOGIN = "part1.relogin_from_managed_host"
UNAUTHORIZED = "part1.unauthorized_source"
MULTI = "part1.multi_source_login"
ITEMS = (RELOGIN, UNAUTHORIZED, MULTI)


def _ok(hits):
    return {"ok": True, "hits": hits, "error": ""}


def _login(host, user, source, logins=1, first=T0, last=None):
    return {
        "host_name": host,
        "user_name": user,
        "source_address": source,
        "logins": logins,
        "first_us": first,
        "last_us": first if last is None else last,
    }


def _collected(hosts):
    return _ok([{"name": h, "day": d, "records": 3} for h in hosts for d in OCT])


def _model(logins=(), reference=REFERENCE, gap_free=("h-web", "h-db"), results=None):
    res = {
        "collection_hosts_daily": _collected(gap_free),
        "collection_switch_daily": _ok([]),
        "collection_fortigate_daily": _ok([]),
        "source_logins": _ok(list(logins)),
        "source_login_minutes": _ok([]),
    }
    res.update(results or {})
    settings = {
        "collection_targets": {"hosts": ["h-web", "h-db"], "devices": []},
        "sources": {"reference": reference, "managed_addresses": MANAGED},
    }
    meta = {"run_id": "r", "started_at": STARTED, "timezone": TZ, "period": review_period(STARTED, TZ)}
    return build_model(res, {**meta, "settings": settings})


def _item(model, key):
    return next(i for i in model["part1"] if i["key"] == key)


def _col(item, name):
    return [dict(zip(item["columns"], r, strict=True))[name] for r in item["rows"]]


@pytest.mark.spec("SCE-001")
def test_without_the_reference_document_the_three_source_items_are_a_reference_list_failure():
    references: list[Any] = [None, {}, "garbage"]
    for reference in references:
        m = _model(logins=[_login("h-web", "alice", OUTSIDE)], reference=reference)
        for key in ITEMS:
            item = _item(m, key)
            assert item["status"] == "failed", (reference, key)
            assert item["status_label"] == "조회 실패(기준 목록)", (reference, key)


@pytest.mark.spec("SCE-001")
def test_a_reference_document_with_a_malformed_address_is_a_reference_list_failure():
    bad = dict(REFERENCE, normal_sources=[{"address": "not-an-address", "name": "x"}])
    for key in ITEMS:
        assert _item(_model(reference=bad), key)["status_label"] == "조회 실패(기준 목록)"


@pytest.mark.spec("SCE-002")
def test_a_login_whose_source_is_a_managed_host_address_is_listed_under_item_6():
    m = _model(
        logins=[
            _login("h-web", "alice", RELAY, logins=3, first=T0, last=T0 + 3600 * 1000000),
            _login("h-db", "bob", NAT_ONLY),
            _login("h-web", "carol", OFFICE),  # 정상 접속 위치(관리 호스트 아님): 6번 아님
            _login("h-relay", "dave", RELAY),  # 자기 자신에게 로그인: 다른 시스템이 아니다
        ]
    )
    item = _item(m, RELOGIN)
    assert item["status"] == "auto" and item["verdict"] == "확인 필요"
    rows = [dict(zip(item["columns"], r, strict=True)) for r in item["rows"]]
    assert [(r["접속한 서버"], r["접속 위치"], r["대상 호스트"], r["계정"], r["건수"]) for r in rows] == [
        ("h-gw", NAT_ONLY, "h-db", "bob", 1),
        ("h-relay", RELAY, "h-web", "alice", 3),
    ]
    assert rows[0]["개인정보처리시스템"] == "예" and rows[1]["개인정보처리시스템"] == "아니오"
    assert rows[1]["처음"] == "2026-10-15 10:00" and rows[1]["마지막"] == "2026-10-15 11:00"


@pytest.mark.spec("SCE-002")
def test_no_login_from_a_managed_host_is_no_finding():
    item = _item(_model(logins=[_login("h-web", "carol", OFFICE)]), RELOGIN)
    assert item["status"] == "auto" and item["verdict"] == "이상 없음" and item["rows"] == []


@pytest.mark.spec("SCE-003")
def test_a_login_from_outside_the_normal_sources_is_listed_under_item_7_and_cidr_ranges_count_as_normal():
    m = _model(
        logins=[
            _login("h-db", "alice", OUTSIDE, logins=2),
            _login("h-web", "bob", "198.51.100.5"),  # SNAT /28 안: 정상
            _login("h-web", "bob", "198.51.100.20"),  # /28 밖
            _login("h-web", "carol", OFFICE),  # 정상
            _login("h-web", "dave", RELAY),  # 관리 서버 주소는 6번에서 본다
            _login("h-web", "erin", "2001:db8::7"),
            _login("h-web", "frank", ""),
        ]
    )
    item = _item(m, UNAUTHORIZED)
    # 장비 그룹이 비면 #7 판정이 7·12번을 일부 자동으로 만든다. 여기서는 출발지 판정만 본다.
    assert item["status"] in ("auto", "partial") and item["verdict"] == "확인 필요"
    rows = [dict(zip(item["columns"], r, strict=True)) for r in item["rows"]]
    assert [(r["접속 위치"], r["대상 호스트"], r["계정"], r["건수"], r["개인정보처리시스템"]) for r in rows] == [
        ("(접속 위치 없음)", "h-web", "frank", 1, "아니오"),
        ("192.0.2.77", "h-db", "alice", 2, "예"),
        ("198.51.100.20", "h-web", "bob", 1, "아니오"),
        ("2001:db8::7", "h-web", "erin", 1, "아니오"),
    ]


@pytest.mark.spec("SCE-004")
def test_a_missing_personal_info_list_marks_the_rows_unspecified_not_no():
    no_pii = {k: v for k, v in REFERENCE.items() if k != "personal_info_systems"}
    item = _item(_model(logins=[_login("h-db", "alice", OUTSIDE)], reference=no_pii), UNAUTHORIZED)
    assert _col(item, "개인정보처리시스템") == ["미지정"]


@pytest.mark.spec("SCE-003")
def test_logins_only_from_normal_sources_are_no_finding_under_item_7():
    item = _item(_model(logins=[_login("h-web", "carol", OFFICE), _login("h-db", "bob", "198.51.100.1")]), UNAUTHORIZED)
    # 장비 그룹이 비면 #7 판정이 7·12번을 일부 자동으로 만든다. 여기서는 출발지 판정만 본다.
    assert item["status"] in ("auto", "partial") and item["verdict"] == "이상 없음"


@pytest.mark.spec("SCE-005")
def test_a_host_with_a_collection_gap_makes_items_6_7_12_partial_not_a_plain_no_finding():
    m = _model(logins=[_login("h-web", "carol", OFFICE)], gap_free=("h-web",))  # h-db는 전월 로그 없음
    for key in ITEMS:
        item = _item(m, key)
        assert item["status"] == "partial" and item["verdict"] == "이상 없음", key
        assert "h-db" in item["summary"], key


@pytest.mark.spec("SCE-006")
def test_a_failed_login_search_is_a_query_failure_of_items_6_and_7_only():
    m = _model(results={"source_logins": {"ok": False, "hits": [], "error": "HTTP 401(인증·권한)"}})
    for key in (RELOGIN, UNAUTHORIZED):
        assert _item(m, key)["status_label"] == "조회 실패(HTTP 401(인증·권한))"
    assert _item(m, MULTI)["status"] in ("auto", "partial")  # 장비 그룹이 비면 partial(#7)


EXCLUDED = [{"address": RELAY, "name": "Semaphore 러너"}]


@pytest.mark.spec("SCE-007")
def test_excluded_source_is_dropped_from_rows_and_counted_in_relogin_summary():
    ref = dict(REFERENCE, excluded_sources=EXCLUDED)
    logins = [_login("h-web", "ppzxc", RELAY, logins=4), _login("h-db", "ppzxc", RELAY)]
    item = _item(_model(logins=logins, reference=ref), RELOGIN)
    assert item["verdict"] == "이상 없음" and not item["rows"]
    assert "예외 2건" in item["summary"]


@pytest.mark.spec("SCE-007")
def test_excluded_source_does_not_hide_other_managed_hosts_and_may_be_a_cidr():
    ref = dict(REFERENCE, excluded_sources=EXCLUDED)
    item = _item(_model(logins=[_login("h-web", "u", RELAY), _login("h-web", "u", NAT_ONLY)], reference=ref), RELOGIN)
    assert _col(item, "접속 위치") == [NAT_ONLY] and "예외 1건" in item["summary"]
    ref = dict(REFERENCE, excluded_sources=[{"address": "198.51.100.32/27", "name": "러너 대역"}])
    item = _item(_model(logins=[_login("h-web", "u", RELAY)], reference=ref), RELOGIN)
    assert not item["rows"] and "예외 1건" in item["summary"]


@pytest.mark.spec("SCE-007")
def test_no_exception_mention_without_excluded_sources():
    item = _item(_model(logins=[_login("h-web", "u", RELAY)]), RELOGIN)
    assert "예외" not in item["summary"] and len(item["rows"]) == 1


@pytest.mark.spec("SCE-007")
def test_excluded_source_is_dropped_from_item_7_and_counted():
    ref = dict(REFERENCE, excluded_sources=[{"address": OUTSIDE, "name": "점검 장비"}])
    item = _item(
        _model(logins=[_login("h-web", "u", OUTSIDE), _login("h-web", "u", "192.0.2.99")], reference=ref), UNAUTHORIZED
    )
    assert _col(item, "접속 위치") == ["192.0.2.99"] and "예외 1건" in item["summary"]


@pytest.mark.spec("SCE-007")
def test_malformed_excluded_sources_fail_the_reference():
    ref = dict(REFERENCE, excluded_sources=[{"address": "not-an-ip"}])
    item = _item(_model(logins=[_login("h-web", "u", RELAY)], reference=ref), RELOGIN)
    assert item["status"] == "failed" and "기준 목록" in item["reason"]


@pytest.mark.spec("SCE-008")
def test_an_ipv4_mapped_ipv6_source_is_judged_as_its_ipv4_address():
    def mapped(a):
        return "::ffff:" + a

    reference = dict(REFERENCE, excluded_sources=[{"address": "192.0.2.0/24"}])
    m = _model(
        logins=[
            _login("h-web", "alice", mapped(OFFICE)),  # 정상 접속 위치: 7번 아님
            _login("h-web", "bob", mapped(RELAY)),  # 관리 서버 주소: 6번
            _login("h-web", "carol", mapped(OUTSIDE)),  # 예외 접속 위치: 6·7번 밖
            _login("h-web", "dave", mapped("198.51.100.77")),  # 정상도 예외도 아님: 7번
        ],
        reference=reference,
    )
    assert _col(_item(m, RELOGIN), "계정") == ["bob"]
    assert _col(_item(m, UNAUTHORIZED), "계정") == ["dave"]
