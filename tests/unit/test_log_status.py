"""3부 2~5번(보존·시각 동기·백업·알림 이력). 원본 tests/test_host_audit_log_review_status.py의 사례. 쿼리 문자열은 시험하지 않는다."""

from itertools import chain

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries

TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"
OCT = [f"2026-10-{d:02d}" for d in range(1, 32)]
HOSTS = ("host-a", "host-b")


def _ok(hits):
    return {"ok": True, "hits": hits, "error": ""}


def _fail(error="HTTP 401(인증·권한)"):
    return {"ok": False, "hits": [], "error": error}


def _daily(name, days):
    return [{"name": name, "day": d, "records": 3} for d in days]


def _model(results=None, hosts=HOSTS, log_management=None):
    base = {
        "collection_hosts_daily": _ok(list(chain.from_iterable(_daily(h, OCT) for h in hosts))),
        "collection_switch_daily": _ok([]),
        "collection_fortigate_daily": _ok([]),
    }
    base.update(results or {})
    settings: dict = {"collection_targets": {"hosts": list(hosts), "devices": []}}
    if log_management is not None:
        settings["log_management"] = log_management
    meta = {
        "run_id": "r",
        "started_at": STARTED,
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": settings,
    }
    return build_model(base, meta)


def _item(model, key):
    return next(i for i in model["part3"] if i["key"] == "part3." + key)


def _sync(name, status="synced", readings=8000, max_offset_ms=3):
    return {"name": name, "sync_status": status, "readings": readings, "max_offset_ms": max_offset_ms}


@pytest.mark.spec("STA-003")
def test_every_host_synced_within_one_second_is_ok():
    item = _item(_model({"status_time_sync": _ok([_sync("host-a"), _sync("host-b", max_offset_ms=None)])}), "time_sync")
    assert (item["status_label"], item["verdict"]) == ("자동 점검", "이상 없음")
    assert [r[0] for r in item["rows"]] == ["host-a", "host-b"] and item["rows"][0][-1] == "이상 없음"


@pytest.mark.spec("STA-003")
def test_unsynced_readings_or_an_offset_over_one_second_need_a_check():
    hits = [
        _sync("host-a", readings=7990),
        _sync("host-a", "unsynced", readings=10),
        _sync("host-b", max_offset_ms="-1500.5"),
    ]
    item = _item(_model({"status_time_sync": _ok(hits)}), "time_sync")
    rows = {r[0]: r for r in item["rows"]}
    assert item["verdict"] == "확인 필요" and rows["host-a"][-1] == rows["host-b"][-1] == "확인 필요"


@pytest.mark.spec("STA-003")
def test_a_host_without_readings_or_without_a_tool_is_unverifiable_not_ok():
    item = _item(_model({"status_time_sync": _ok([_sync("host-a", "no_tool")])}), "time_sync")
    assert {r[0]: r[-1] for r in item["rows"]} == {
        "host-a": "확인 불가(동기 도구 없음)",
        "host-b": "확인 불가(판독 없음)",
    }
    assert (item["status_label"], item["verdict"]) == ("일부 자동", "확인 필요")


@pytest.mark.spec("STA-003")
def test_a_collection_gap_host_is_marked_as_such_in_time_sync_and_backup():
    results = {
        "collection_hosts_daily": _ok(_daily("host-a", OCT)),
        "status_time_sync": _ok([_sync("host-a")]),
        "status_backup_daily": _ok(_runs("host-a", OCT)),
        "status_backup_other_failures": _ok([]),
    }
    m = _model(results)
    assert {r[0]: r[-1] for r in _item(m, "time_sync")["rows"]}["host-b"] == "확인 불가(로그가 없는 날)"
    assert {r[0]: r[-1] for r in _item(m, "backup")["rows"]}["host-b"] == "성공 없음(로그가 없는 날)"


@pytest.mark.spec("STA-003")
def test_a_failed_time_sync_query_is_a_query_failure():
    item = _item(_model({"status_time_sync": _fail()}), "time_sync")
    assert (item["status_label"], item["verdict"]) == ("조회 실패(HTTP 401(인증·권한))", "")


def _runs(name, days, success=True, runs=1):
    return [{"name": name, "day": d, "success": success, "runs": runs} for d in days]


def _backup(daily, others=None):
    return {"status_backup_daily": _ok(daily), "status_backup_other_failures": _ok(others or [])}


@pytest.mark.spec("STA-004")
def test_daily_successful_backups_on_every_target_are_ok():
    item = _item(_model(_backup(_runs("host-a", OCT) + _runs("host-b", OCT))), "backup")
    assert (item["status_label"], item["verdict"]) == ("자동 점검", "이상 없음")
    assert {r[0]: r[-1] for r in item["rows"]} == {"host-a": "이상 없음", "host-b": "이상 없음"}


@pytest.mark.spec("STA-004")
def test_a_failure_missing_days_and_a_host_without_success_are_reported_per_host():
    daily = (
        _runs("host-a", OCT)
        + _runs("host-a", ["2026-10-07"], success="false", runs=2)
        + _runs("host-b", OCT[:28])
        + _runs("host-c", ["2026-10-02"], success=False)
    )
    item = _item(_model(_backup(daily), hosts=("host-a", "host-b", "host-c")), "backup")
    rows = {r[0]: r for r in item["rows"]}
    assert item["verdict"] == "확인 필요"
    assert rows["host-a"][1:] == [31, 2, "", "실패 2회"]
    assert rows["host-b"][1:] == [28, 0, "10-29~10-31", "누락 3일"]
    assert rows["host-c"][1:] == [0, 1, "전체", "성공 없음"]


@pytest.mark.spec("STA-004")
def test_maintenance_and_integrity_check_failures_need_a_check():
    others = [{"job": "maintenance", "command": "check", "failures": 1}]
    item = _item(_model(_backup(_runs("host-a", OCT) + _runs("host-b", OCT), others)), "backup")
    assert item["verdict"] == "확인 필요"
    assert ["maintenance/check", "-", 1, "", "실패 1회"] in item["rows"]


@pytest.mark.spec("STA-004")
def test_a_failed_backup_query_is_a_query_failure_even_when_only_the_other_query_failed():
    item = _item(
        _model({"status_backup_daily": _fail("연결 불가·시간 초과"), "status_backup_other_failures": _ok([])}), "backup"
    )
    assert item["status_label"] == "조회 실패(연결 불가·시간 초과)"
    other = _item(_model(_backup(_runs("host-a", OCT)) | {"status_backup_other_failures": _fail("HTTP 500")}), "backup")
    assert other["status"] == "failed" and other["rows"]  # 조회한 부분만 남는다


RETENTION = {"security_logs": 365, "system_logs": 365, "backup_logs": 365}


@pytest.mark.spec("STA-005")
def test_declared_retention_of_one_year_meets_the_standard_but_the_server_value_is_for_people():
    item = _item(_model(log_management={"retention_days": RETENTION}), "retention")
    assert (item["status_label"], item["verdict"]) == ("일부 자동", "이상 없음")
    assert ["security_logs", 365, 365, "이상 없음"] in item["rows"]
    assert "_search" in item["summary"] or "_search" in item["method"]


@pytest.mark.spec("STA-005")
def test_a_shorter_log_type_or_a_personal_information_system_needs_a_check():
    short = _item(_model(log_management={"retention_days": dict(RETENTION, system_logs=180)}), "retention")
    assert short["verdict"] == "확인 필요" and ["system_logs", 180, 365, "기준 미달"] in short["rows"]
    pii = _item(_model(log_management={"retention_days": RETENTION, "personal_info_system": True}), "retention")
    assert pii["verdict"] == "확인 필요" and ["security_logs", 365, 730, "기준 미달"] in pii["rows"]


@pytest.mark.spec("STA-005")
def test_no_declared_retention_is_unavailable_not_ok():
    assert _item(_model(), "retention")["status_label"] == "점검 불가(보존 기간 설정 없음)"


@pytest.mark.spec("STA-006")
def test_alert_history_is_a_manual_check_because_search_cannot_read_it():
    item = _item(_model(), "alert_history")
    assert (item["status_label"], item["verdict"]) == ("사람 대조", "")
    assert "알림" in item["method"] and "_search" in item["summary"]


@pytest.mark.spec("STA-003")
def test_the_status_queries_are_registered():
    qs = {q["name"] for q in build_queries(review_period(STARTED, TZ))}
    assert {"status_time_sync", "status_backup_daily", "status_backup_other_failures"} <= qs


@pytest.mark.spec("STA-007")
def test_the_first_page_part3_status_follows_the_part3_results():
    m = _model(
        {"status_time_sync": _ok([_sync("host-a")]), "collection_hosts_daily": _ok(_daily("host-a", OCT))},
        log_management={"retention_days": RETENTION},
    )
    dash = {p["no"]: p for p in m["dashboard"]["part3"]}
    for item in m["part3"]:
        assert (dash[item["no"]]["status_label"], dash[item["no"]]["verdict"]) == (
            item["status_label"],
            item["verdict"],
        )
    assert dash[1]["verdict"] == "확인 필요" and dash[2]["status_label"] == "일부 자동"
    assert [a["no"] for a in m["dashboard"]["attention"] if a["part"] == 3] == [1, 3]
