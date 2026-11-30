"""1부 13번(명령 폭주)과 장비 관리자 로그인(FortiGate·syslog 스위치). 원본 tests/test_host_audit_log_review_devices.py를 옮겼다.

필터 직접 테스트: 조회 결과·기준 설정을 넣고 항목 상태·판정·표만 본다. 장비·계정 이름과 주소는 가짜 값(RFC 5737)이다.
"""

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import devices
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import result
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period

pytestmark = pytest.mark.devices

TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"  # KST 11-01 07:00 -> 2026-10 점검
OCT = [f"2026-10-{d:02d}" for d in range(1, 32)]
HOSTS = ("host-a", "host-b")
FW = ("fw-a",)
SW = ("sw-a",)
HOLIDAYS = {2026: ["2026-10-03", "2026-10-05", "2026-10-09"]}
OFFICE = "203.0.113.10"
OUTSIDE = "192.0.2.77"
T0 = 1792026000 * 1000000  # 2026-10-15(목) 10:00:00 KST
MIN = 60 * 1000000


def _ok(hits):
    return {"ok": True, "hits": hits, "error": ""}


def _fail(error="HTTP 503"):
    return {"ok": False, "hits": [], "error": error}


def _every_day(names):
    return [{"name": n, "day": d, "records": 3} for n in names for d in OCT]


def _results(**override):
    out = {
        "collection_hosts_daily": _ok(_every_day(HOSTS)),
        "collection_switch_daily": _ok(_every_day(SW)),
        "collection_fortigate_daily": _ok(_every_day(FW)),
        "source_login_minutes": _ok([]),
        "command_burst_sudo_minutely": _ok([]),
        "device_fortigate_logins": _ok([]),
        "device_fortigate_changes": _ok([]),
        "device_switch_login_failures": _ok([]),
        "device_switch_config_changes": _ok([]),
    }
    out.update(override)
    return out


PARSING = {
    "fortigate": {
        "part1.unauthorized_account": "auto",
        "part1.login_failures": "auto",
        "part1.off_hours_login": "auto",
        "part1.off_hours_privilege": "auto",
        "part1.unauthorized_source": "auto",
        "part1.multi_source_login": "auto",
    },
    "switch": {"part1.login_failures": "partial", "part1.off_hours_privilege": "partial"},
}


def _settings(burst=None, devices="default", admin_accounts="default"):
    s = {
        "collection_targets": {"hosts": list(HOSTS), "devices": list(FW + SW)},
        "accounts": {
            "business_hours": {"start": 8, "end": 20},
            "holidays": HOLIDAYS,
            "failure_threshold": 5,
            "failure_window_minutes": 10,
        },
        "sources": {
            "reference": {"normal_sources": [{"address": OFFICE, "name": "사무실"}]},
            "managed_addresses": {},
            "window_seconds": 120,
            "min_sources": 2,
        },
        "command_burst": burst if burst is not None else {"threshold": 30, "window_minutes": 2},
    }
    if devices == "default":
        admins = [{"device": "fw-a", "accounts": ["fwadmin"]}] if admin_accounts == "default" else admin_accounts
        devices = {"fortigate": list(FW), "switch": list(SW), "parsing": PARSING, "admin_accounts": admins}
    if devices is not None:
        s["devices"] = devices
    return s


def _model(results=None, settings=None):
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


def _item(model, no):
    return next(i for i in model["part1"] if i["no"] == no)


def _sudo(minute, runs, user="alice", host="host-a"):
    return {"host": host, "user": user, "minute": minute, "runs": runs}


def _ctx(results=None, gap=()):
    return {
        "period": review_period(STARTED, TZ),
        "results": results if results is not None else _results(),
        "settings": _settings(),
        "collection_gap": set(gap),
    }


# ------------------------------------------------------------------ 13번: 같은 계정의 2분 내 sudo 집중


def test_29_sudo_runs_within_two_minutes_is_no_finding_and_the_limit_is_printed():
    m = _model(_results(command_burst_sudo_minutely=_ok([_sudo("2026-10-15 10:00", 20), _sudo("2026-10-15 10:01", 9)])))
    item = _item(m, 13)
    assert (item["status"], item["verdict"]) == ("auto", "이상 없음")
    assert "2분" in item["criterion"] and "30회" in item["criterion"]
    assert "sudo 명령만 본다" in item["criterion"]


def test_30_sudo_runs_within_two_minutes_across_hosts_of_one_account_is_listed():
    hits = [_sudo("2026-10-15 10:00", 20), _sudo("2026-10-15 10:01", 10, host="host-b"), _sudo("2026-10-15 10:02", 25)]
    item = _item(_model(_results(command_burst_sudo_minutely=_ok(hits))), 13)
    assert (item["status"], item["verdict"]) == ("auto", "확인 필요")
    assert len(item["rows"]) == 1
    row = dict(zip(item["columns"], item["rows"][0], strict=True))
    assert row["계정"] == "alice" and row["2분 내 최대 sudo"] == 35 and row["처음 시각(KST)"] == "2026-10-15 10:01"
    assert row["호스트"] == "host-a, host-b"


def test_runs_three_minutes_apart_are_not_one_window_and_thresholds_come_from_the_settings():
    hits = [_sudo("2026-10-15 10:00", 20), _sudo("2026-10-15 10:02", 20)]
    res = _results(command_burst_sudo_minutely=_ok(hits))
    assert _item(_model(res), 13)["verdict"] == "이상 없음"
    item = _item(_model(res, _settings(burst={"threshold": 20, "window_minutes": 1})), 13)
    assert item["verdict"] == "확인 필요" and "1분" in item["criterion"] and "20회" in item["criterion"]


def test_a_failed_sudo_search_is_a_query_failure_of_item_13():
    item = _item(_model(_results(command_burst_sudo_minutely=_fail())), 13)
    assert item["status_label"] == "조회 실패(HTTP 503)"


def test_item_13_is_partial_check_when_a_host_has_a_collection_gap_or_the_gap_search_failed():
    gap = devices.judge_command_burst(_ctx(gap={"host-a"}))
    assert (gap["status"], gap["verdict"]) == ("partial", "확인 필요")
    assert "host-a" in gap["summary"]
    blind = devices.judge_command_burst(_ctx(_results(collection_hosts_daily=_fail())))
    assert (blind["status"], blind["verdict"]) == ("partial", "확인 필요")
    assert "로그가 없는 날을 확인하지 못함(HTTP 503)" in blind["summary"]


# ------------------------------------------------------------------ 장비 관리자 로그인(1·2·3·4·7·12번)


def _section(item, kind):
    return next(s for s in item["sections"] if s["kind"] == kind)


def _fgt(minute, user="fwadmin", source=OFFICE, outcome="success", logins=1, device="fw-a", first=None):
    first = T0 if first is None else first
    return {
        "device": device,
        "user": user,
        "source": source,
        "minute": minute,
        "outcome": outcome,
        "logins": logins,
        "first_us": first,
        "last_us": first,
    }


def _extend(key, ctx):
    """다른 묶음이 이미 이상 없음으로 판정한 서버 결과에 장비 몫을 덧붙인다."""
    return devices.EXTENDS[key](ctx, result("auto", "이상 없음", summary="서버 판정"))


def test_a_switch_without_parsing_is_unavailable_per_item_and_the_item_is_partial_not_dropped():
    item = _item(_model(), 12)
    sw = _section(item, "switch")
    assert sw["status_label"] == "점검 불가(파싱 없음)" and sw["rows"] == []
    assert item["status"] == "partial"
    assert "스위치: 점검 불가(파싱 없음)" in item["summary"]
    assert _section(item, "fortigate")["status"] == "auto"
    assert item["verdict"] == "이상 없음"


def test_with_parsing_switched_off_for_every_kind_each_item_says_so_per_device_kind():
    s = _settings()
    s["devices"]["parsing"] = {}
    for item_key in devices.DEVICE_JUDGES:
        labels = {sec["kind"]: sec["status_label"] for sec in _extend(item_key, {**_ctx(), "settings": s})["sections"]}
        assert labels == {"fortigate": "점검 불가(파싱 없음)", "switch": "점검 불가(파싱 없음)"}


def test_an_empty_or_missing_device_group_is_unavailable_with_a_reason_never_silent_no_finding():
    for dev in (None, {"fortigate": [], "switch": [], "parsing": PARSING}):
        item = _item(_model(settings=_settings(devices=dev)), 12)
        labels = {sec["kind"]: sec["status_label"] for sec in item["sections"]}
        assert labels == {"fortigate": "점검 불가(장비 그룹 비어 있음)", "switch": "점검 불가(장비 그룹 비어 있음)"}
        assert item["status"] == "partial"
    only_fw = {"fortigate": list(FW), "switch": [], "parsing": PARSING}
    item = _item(_model(settings=_settings(devices=only_fw)), 12)
    assert _section(item, "fortigate")["status"] == "auto"
    assert _section(item, "switch")["status_label"] == "점검 불가(장비 그룹 비어 있음)"


def test_a_fortigate_admin_login_by_an_account_outside_the_device_list_is_listed_under_item_1():
    hits = [_fgt("2026-10-15 10:00"), _fgt("2026-10-15 10:05", user="intruder", logins=2)]
    res = _extend("part1.unauthorized_account", _ctx(_results(device_fortigate_logins=_ok(hits))))
    fw = _section(res, "fortigate")
    assert (fw["status"], fw["verdict"]) == ("auto", "확인 필요")
    assert fw["rows"] == [["fw-a", "intruder", 2, ""]]
    assert res["verdict"] == "확인 필요"


def test_without_a_device_admin_list_every_fortigate_login_account_is_listed_as_no_list():
    ctx = {
        **_ctx(_results(device_fortigate_logins=_ok([_fgt("2026-10-15 10:00")]))),
        "settings": _settings(admin_accounts=None),
    }
    fw = _section(_extend("part1.unauthorized_account", ctx), "fortigate")
    assert fw["rows"] == [["fw-a", "fwadmin", 1, "등록된 장비 관리자 계정 목록 없음"]]
    assert fw["verdict"] == "확인 필요"


def test_without_a_device_admin_list_and_without_logins_the_reason_is_shown_not_no_finding():
    ctx = {**_ctx(), "settings": _settings(admin_accounts=None)}
    fw = _section(_extend("part1.unauthorized_account", ctx), "fortigate")
    assert fw["verdict"] == "확인 필요" and "등록된 장비 관리자 계정 목록 없음" in fw["summary"]


def test_a_device_missing_from_the_admin_list_has_its_login_accounts_listed_as_no_list():
    s = _settings()
    s["devices"]["fortigate"] = ["fw-a", "fw-b"]
    s["collection_targets"]["devices"].append("fw-b")
    hits = [_fgt("2026-10-15 10:00"), _fgt("2026-10-15 10:00", device="fw-b")]
    res = _results(device_fortigate_logins=_ok(hits), collection_fortigate_daily=_ok(_every_day(("fw-a", "fw-b"))))
    fw = _section(_extend("part1.unauthorized_account", {**_ctx(res), "settings": s}), "fortigate")
    assert fw["rows"] == [["fw-b", "fwadmin", 1, "등록된 장비 관리자 계정 목록 없음"]]


def test_fortigate_failures_4_in_10_minutes_is_no_finding_and_5_is_listed_under_item_2():
    four = [_fgt(f"2026-10-15 10:0{i}", outcome="failure") for i in range(4)]
    item_key = "part1.login_failures"
    assert (
        _section(_extend(item_key, _ctx(_results(device_fortigate_logins=_ok(four)))), "fortigate")["verdict"]
        == "이상 없음"
    )
    five = [*four, _fgt("2026-10-15 10:09", outcome="failure")]
    fw = _section(_extend(item_key, _ctx(_results(device_fortigate_logins=_ok(five)))), "fortigate")
    assert fw["verdict"] == "확인 필요"
    assert fw["rows"] == [["fw-a", "fwadmin", 5, "2026-10-15 10:00", 5]]


def test_switch_login_failures_are_judged_per_device_only_and_partial_under_item_2():
    hits = [{"device": "sw-a", "minute": f"2026-10-15 10:0{i}", "failures": 1} for i in range(5)]
    sw = _section(_extend("part1.login_failures", _ctx(_results(device_switch_login_failures=_ok(hits)))), "switch")
    assert (sw["status"], sw["verdict"]) == ("partial", "확인 필요")
    assert sw["rows"] == [["sw-a", 5, "2026-10-15 10:00", 5]]
    assert "계정" in sw["summary"]  # 계정이 구조화되지 않았다는 한계


def test_fortigate_logins_whose_result_is_unknown_are_not_counted_as_no_finding():
    ctx = _ctx(_results(device_fortigate_logins=_ok([_fgt("2026-10-15 10:00", outcome="")])))
    for item_key in (
        "part1.unauthorized_account",
        "part1.login_failures",
        "part1.off_hours_login",
        "part1.unauthorized_source",
    ):
        fw = _section(_extend(item_key, ctx), "fortigate")
        assert (fw["status"], fw["verdict"]) == ("partial", "확인 필요"), item_key
        assert "결과를 알 수 없는 로그인 1건" in fw["summary"]


def test_a_fortigate_admin_login_off_hours_is_listed_under_item_3_and_19_59_is_business_hours():
    hits = [_fgt("2026-10-15 19:59"), _fgt("2026-10-15 20:00"), _fgt("2026-10-17 11:00")]
    fw = _section(_extend("part1.off_hours_login", _ctx(_results(device_fortigate_logins=_ok(hits)))), "fortigate")
    assert fw["verdict"] == "확인 필요"
    assert fw["rows"] == [["fw-a", "fwadmin", "주말·야간", 2, ["10-15 20시", "10-17 11시"]]]


def test_off_hours_admin_account_changes_are_findings_other_config_and_ha_sync_are_reference_under_item_4():
    changes = [
        {"device": "fw-a", "user": "fwadmin", "hour": "2026-10-15 22", "target": "config", "via": "", "changes": 3},
        {"device": "fw-a", "user": "fwadmin", "hour": "2026-10-15 22", "target": "admin", "via": "ha", "changes": 2},
    ]
    judge = "part1.off_hours_privilege"
    fw = _section(_extend(judge, _ctx(_results(device_fortigate_changes=_ok(changes)))), "fortigate")
    assert fw["verdict"] == "이상 없음" and len(fw["rows"]) == 2
    changes.append(
        {"device": "fw-a", "user": "fwadmin", "hour": "2026-10-17 09", "target": "admin", "via": "", "changes": 1}
    )
    fw = _section(_extend(judge, _ctx(_results(device_fortigate_changes=_ok(changes)))), "fortigate")
    assert fw["verdict"] == "확인 필요"
    assert [r[2] for r in fw["rows"]] == ["HA 동기화(참고)", "관리자 계정·권한 변경", "설정 변경(참고)"]


def test_off_hours_switch_config_changes_are_partial_findings_under_item_4():
    hits = [
        {"device": "sw-a", "hour": "2026-10-15 23", "changes": 1},
        {"device": "sw-a", "hour": "2026-10-15 10", "changes": 4},
    ]
    sw = _section(
        _extend("part1.off_hours_privilege", _ctx(_results(device_switch_config_changes=_ok(hits)))), "switch"
    )
    assert (sw["status"], sw["verdict"]) == ("partial", "확인 필요")
    assert sw["rows"] == [["sw-a", "설정 변경(SYS-5-CONFIG_I)", "야간", 1, ["10-15 23시"]]]


def test_a_fortigate_admin_login_from_outside_the_normal_sources_is_listed_under_item_7():
    hits = [_fgt("2026-10-15 10:00"), _fgt("2026-10-15 10:30", source=OUTSIDE)]
    fw = _section(_extend("part1.unauthorized_source", _ctx(_results(device_fortigate_logins=_ok(hits)))), "fortigate")
    assert fw["verdict"] == "확인 필요"
    assert [r[:4] for r in fw["rows"]] == [[OUTSIDE, "fw-a", "fwadmin", 1]]


def test_a_fortigate_admin_login_from_a_managed_host_is_shown_but_not_a_finding_under_item_7():
    ctx = _ctx(_results(device_fortigate_logins=_ok([_fgt("2026-10-15 10:00", source="198.51.100.5")])))
    ctx["settings"]["sources"]["managed_addresses"] = {"198.51.100.5": "host-a"}
    fw = _section(_extend("part1.unauthorized_source", ctx), "fortigate")
    assert fw["verdict"] == "이상 없음"
    assert fw["rows"][0][-1] == "관리 호스트 host-a"


def test_the_same_fortigate_admin_from_two_sources_within_two_minutes_is_listed_under_item_12():
    hits = [_fgt("2026-10-15 10:00"), _fgt("2026-10-15 10:02", source=OUTSIDE, first=T0 + 2 * MIN)]
    fw = _section(_item(_model(_results(device_fortigate_logins=_ok(hits))), 12), "fortigate")
    assert fw["verdict"] == "확인 필요" and fw["rows"][0][0] == "fwadmin"
    hits[1] = _fgt("2026-10-15 10:03", source=OUTSIDE, first=T0 + 3 * MIN)
    assert (
        _section(_item(_model(_results(device_fortigate_logins=_ok(hits))), 12), "fortigate")["verdict"] == "이상 없음"
    )


def test_a_failed_device_search_is_a_query_failure_of_that_section_and_the_item_is_partial_check():
    item = _item(_model(_results(device_fortigate_logins=_fail())), 12)
    assert _section(item, "fortigate")["status_label"] == "조회 실패(HTTP 503)"
    assert (item["status"], item["verdict"]) == ("partial", "확인 필요")


def test_a_failed_server_search_stays_a_query_failure_with_the_device_sections_attached():
    item = _item(_model(_results(source_login_minutes=_fail())), 12)
    assert item["status_label"] == "조회 실패(HTTP 503)" and item["verdict"] == ""
    assert {s["kind"] for s in item["sections"]} == {"fortigate", "switch"}


def test_a_failed_device_collection_search_makes_that_kind_partial_check_not_no_finding():
    ctx = _ctx(_results(collection_fortigate_daily=_fail()))
    fw = _section(_extend("part1.unauthorized_account", ctx), "fortigate")
    assert (fw["status"], fw["verdict"]) == ("partial", "확인 필요")
    assert "로그가 없는 날을 확인하지 못함(HTTP 503)" in fw["summary"]
    sw = _section(_extend("part1.login_failures", ctx), "switch")
    assert sw["verdict"] == "이상 없음" and "로그가 없는 날을 확인하지 못함" not in sw["summary"]


def test_a_device_with_a_collection_gap_is_not_judged_as_no_finding():
    fw = _section(_extend("part1.unauthorized_account", _ctx(gap={"fw-a"})), "fortigate")
    assert (fw["status"], fw["verdict"]) == ("partial", "확인 필요")
    assert "fw-a" in fw["summary"]
