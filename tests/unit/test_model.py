"""보고서 모델·조회 정규화(원본 tests/test_host_audit_log_review.py에서 옮긴 사례). 판정 엔진 경계의 테스트다.

외부 동작만 본다: 조회 응답과 설정을 넣고 항목 상태·사유·사람 칸을 본다.
"""

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import model as core
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results

TZ = "Asia/Seoul"
RUN_ID = "lr-20261031T220005Z"
STARTED = "2026-10-31T22:00:05Z"
NOT_COLLECTED = "점검 불가(애플리케이션 접속기록·업무 기록 미수집)"


def _meta(**extra):
    meta = {
        "run_id": RUN_ID,
        "run_kind": "scheduled",
        "started_at": STARTED,
        "generated_at": "2026-10-31T22:10:00Z",
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": {"collection_targets": {"hosts": ["host-a", "host-b"], "devices": []}},
    }
    meta.update(extra)
    return meta


def _model(results=None, **extra):
    return build_model(results if results is not None else {}, _meta(**extra))


def _item(model, key):
    return next(i for i in model["part1"] + model["part2"] + model["part3"] if i["key"] == key)


# ------------------------------------------------------------------ 골격


def test_part1_has_the_19_ak034_log_review_items_in_form_order():
    m = _model()
    assert [i["no"] for i in m["part1"]] == list(range(1, 20))
    assert m["part1"][0]["title"] == "접근권한이 부여되지 않은 계정으로 접속한 행위"
    assert m["part1"][2]["title"].endswith("업무시간 외 접속한 경우")
    assert m["part1"][18]["title"] == "수행업무 중 적합하지 않은 파일을 첨부하여 진행한 경우"


def test_parts_two_and_three_are_in_the_model_as_skeletons():
    m = _model()
    assert [i["no"] for i in m["part2"]] == list(range(1, 10))
    assert {i["status_label"] for i in m["part2"]} == {"사람 대조"}
    assert all(i["rows"] == [] and i["verdict"] == "" for i in m["part2"])
    assert [i["no"] for i in m["part3"]] == list(range(1, 7))


@pytest.mark.spec("RPT-010")
def test_an_item_without_a_judge_is_unavailable_not_implemented_never_ok(monkeypatch):
    monkeypatch.delitem(core.JUDGES, "part3.previous_signed_copy")  # 판정이 아직 없는 항목을 흉내 낸다
    m = _model()
    for key in ("part3.previous_signed_copy",):
        item = _item(m, key)
        assert item["status"] == "unavailable"
        assert item["status_label"] == "점검 불가(미구현)"
        assert item["verdict"] == ""


def test_items_that_need_application_records_say_so_every_month():
    m = _model()
    not_collected = {i["no"] for i in m["part1"] if i["status_label"] == NOT_COLLECTED}
    assert not_collected == {8, 9, 10, 11, 14, 15, 16, 17, 18, 19}


@pytest.mark.spec("RPT-008")
def test_the_five_item_statuses_are_in_the_model_legend_and_counts():
    m = _model()
    labels = ["자동 점검", "일부 자동", "사람 대조", "점검 불가", "조회 실패"]
    assert [c["label"] for c in m["counts"]] == labels
    assert [x["label"] for x in m["status_legend"]] == labels
    assert sum(c["count"] for c in m["counts"]) == 19 + 9 + 6 + 6  # 1부(19) + 2부(9) + 3부(6) + 4부(6)


@pytest.mark.spec("RPT-006")
def test_the_people_columns_are_always_empty():
    m = _model()
    for item in m["part1"] + m["part2"] + m["part3"]:
        assert (item["final_verdict"], item["remarks"], item["action"]) == ("", "", "")


def test_the_header_names_the_period_and_the_run():
    m = _model()
    assert m["period"]["label"] == "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)"
    assert m["run_id"] == RUN_ID
    assert m["run_kind"] == "scheduled"
    assert m["started_at"] == "2026-11-01 07:00"
    assert m["generated_at"] == "2026-11-01 07:10"


def test_every_item_key_is_unique_so_judge_modules_can_register_by_key():
    m = _model()
    keys = [i["key"] for i in m["part1"] + m["part2"] + m["part3"]]
    assert len(keys) == len(set(keys))


# ------------------------------------------------------------------ 조회 실패 격리


@pytest.mark.spec("RPT-009")
def test_a_judge_that_raises_marks_only_its_item_and_the_report_is_still_built(monkeypatch):
    def boom(ctx):
        raise KeyError("x")

    monkeypatch.setitem(core.JUDGES, "part1.multi_source_login", boom)
    m = _model()
    assert _item(m, "part1.multi_source_login")["status_label"] == "조회 실패(판정 오류 KeyError)"
    assert m["errors"] == ["part1.multi_source_login: KeyError"]
    assert len(m["part1"]) == 19


def test_a_judge_returning_an_unknown_status_is_a_query_failure_of_that_item(monkeypatch):
    monkeypatch.setitem(core.JUDGES, "part1.multi_source_login", lambda ctx: {"status": "bogus", "reason": ""})
    item = _item(_model(), "part1.multi_source_login")
    assert item["status"] == "failed" and "상태 값" in item["status_label"]


# ------------------------------------------------------------------ 조회 정리


def _uri(name, status=200, hits=None, size=100, json_body=None):
    r = {"item": {"name": name, "size": size}, "status": status}
    if status == 200:
        r["json"] = json_body if json_body is not None else {"hits": hits or []}
    return r


def test_uri_results_become_ok_or_failed_per_query_with_status_only_reasons():
    out = normalize_results(
        {
            "results": [
                _uri("a", hits=[{"x": 1}]),
                _uri("b", status=401),
                _uri("c", status=-1),
                _uri("d", status=500),
                _uri("e", json_body={"error": "x"}),
            ]
        }
    )
    assert out["a"] == {"ok": True, "hits": [{"x": 1}], "error": ""}
    assert out["b"]["error"] == "HTTP 401(인증·권한)" and not out["b"]["ok"]
    assert out["c"]["error"] == "연결 불가·시간 초과"
    assert out["d"]["error"] == "HTTP 500"
    assert out["e"]["error"] == "응답 형식 오류"


@pytest.mark.spec("RPT-009")
def test_a_result_that_reaches_the_requested_size_may_be_truncated_and_is_a_failure():
    out = normalize_results([_uri("a", hits=[{"x": i} for i in range(3)], size=3)])
    assert out["a"] == {"ok": False, "hits": [], "error": "결과가 조회 한도(3행)에 닿음"}


def test_a_problem_before_the_search_fails_every_query_with_that_reason():
    out = normalize_results([{"item": {"name": "a"}, "skipped": True}], "OpenObserve 주소·계정 미설정")
    assert out == {"a": {"ok": False, "hits": [], "error": "OpenObserve 주소·계정 미설정"}}


def test_a_skipped_search_without_a_problem_is_a_failure_not_an_empty_result():
    out = normalize_results([{"item": {"name": "a"}, "skipped": True}])
    assert out["a"]["ok"] is False


@pytest.mark.spec("RPT-009")
def test_a_failed_query_fails_only_its_item_and_the_other_items_keep_their_status():
    reference = {"normal_sources": [{"address": "203.0.113.10", "name": "office"}]}
    m = _model(
        {"source_login_minutes": {"ok": False, "hits": [], "error": "HTTP 503"}},
        settings={"sources": {"reference": reference}},
    )
    assert _item(m, "part1.multi_source_login")["status_label"] == "조회 실패(HTTP 503)"
    assert _item(m, "part3.previous_signed_copy")["status_label"] == "점검 불가(전월 서명본 확인 안 함)"
    assert len(m["part1"]) == 19 and len(m["part3"]) == 6


def test_queries_cover_the_month_in_microseconds_and_every_name_is_unique():
    period = review_period(STARTED, TZ)
    qs = build_queries(period)
    assert qs
    assert len({q["name"] for q in qs}) == len(qs)
    for q in qs:
        assert q["body"]["query"]["start_time"] == period["start_us"]
        assert q["body"]["query"]["end_time"] == period["end_us"]
        assert q["body"]["query"]["size"] == q["size"]
        assert "{offset}" not in q["body"]["query"]["sql"]


def test_a_malformed_start_time_is_an_error_in_the_model_too():
    with pytest.raises(ValueError, match="형식"):
        build_model({}, {"started_at": "x"})
