"""3부 1~5번과 1부 12번을 golden(원본 68f1421 출력)과 맞춘다. 6번(전월 서명본)은 첫 정기 실행(unconfigured)만 의도된 이탈 D5로 새 기대값이다."""

import copy
import json
from pathlib import Path

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import signed
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results

GOLDEN = Path(__file__).resolve().parents[1] / "golden/log_review"
SCENARIOS = ["findings", "clean", "partial_failures", "unconfigured", "all_failed"]
FIELDS = (
    "no",
    "key",
    "title",
    "method",
    "criterion",
    "status",
    "status_label",
    "reason",
    "summary_lines",
    "columns",
    "rows",
)
MULTI = "part1.multi_source_login"


def _load(name):
    return (
        json.loads((GOLDEN / "inputs" / f"{name}.json").read_text(encoding="utf-8")),
        json.loads((GOLDEN / "expected" / f"{name}.json").read_text(encoding="utf-8")),
    )


def _results(inputs, period):
    """캡처가 쓴 방식(scripts/capture_golden_log_review.py ``_expand``)대로 응답을 풀어 정규화한다."""
    sizes = {q["name"]: q["size"] for q in build_queries(period)}  # 다른 티켓의 조회는 아직 없어 한도 1000을 쓴다
    sizes = {n: sizes.get(n, 1000) for n in inputs["responses"]}
    uri = []
    for name, raw in inputs["responses"].items():
        resp = copy.deepcopy(raw)
        body = resp.get("json")
        if isinstance(body, dict) and "hits_repeat" in body:
            rep = body.pop("hits_repeat")
            body["hits"] = [
                dict(rep["row"]) for _ in range(sizes[name] if rep["times"] == "size" else int(rep["times"]))
            ]
        resp["item"] = {"name": name, "size": sizes[name]}
        uri.append(resp)
    return normalize_results(uri, inputs["problem"])


def _model(inputs, expected):
    meta = inputs["meta"]
    settings = copy.deepcopy(inputs["settings"])
    if isinstance(settings.get("sources"), dict):
        settings["sources"]["managed_addresses"] = expected["managed_addresses"]
    period = review_period(meta["started_at"], meta["timezone"])
    prev = inputs["previous_signed"]
    settings["previous_signed_copy"] = signed.previous_lookup(prev["history"], meta, prev["response"], meta["timezone"])
    return build_model(_results(inputs, period), {**meta, "period": period, "settings": settings})


@pytest.mark.spec("STA-008")
@pytest.mark.parametrize("name", SCENARIOS)
def test_part3_items_one_to_five_match_the_golden_status_and_tables(name):
    inputs, expected = _load(name)
    got = [{k: i[k] for k in FIELDS} for i in _model(inputs, expected)["part3"][:5]]
    assert got == [{k: i[k] for k in FIELDS} for i in expected["model"]["part3"][:5]]


@pytest.mark.spec("SGN-001")
@pytest.mark.parametrize("name", [n for n in SCENARIOS if n != "unconfigured"])
def test_part3_item_6_matches_the_golden(name):
    inputs, expected = _load(name)
    fields = [f for f in FIELDS if f != "method"]  # 방법 문구만 다르다(Audit Baseline이 이 저장소에 없다)
    got = {k: _model(inputs, expected)["part3"][5][k] for k in fields}
    assert got == {k: expected["model"]["part3"][5][k] for k in fields}


@pytest.mark.spec("SGN-002")
def test_the_first_scheduled_run_says_baseline_not_none_unlike_the_golden():
    inputs, expected = _load("unconfigured")
    item = _model(inputs, expected)["part3"][5]
    assert item["summary"] == "전월 서명본: 기준 없음(첫 정기 실행)"  # golden: 전월 정기 실행 없음 (D5)
    assert item["status"] == "unavailable"


@pytest.mark.spec("STA-008")
@pytest.mark.parametrize("name", SCENARIOS)
def test_item_12_matches_the_golden_and_a_collection_gap_host_makes_it_partial(name):
    inputs, expected = _load(name)
    # 상태·요약은 장비 관리자 로그인 줄(장비 티켓 몫)이 함께 영향을 줘 따로 본다. 나머지 필드는 golden 그대로여야 한다.
    fields = [f for f in FIELDS if f not in ("summary_lines", "status", "status_label")]
    pick = lambda m: {k: next(i for i in m["part1"] if i["key"] == MULTI)[k] for k in fields}  # noqa: E731
    model = _model(inputs, expected)
    assert pick(model) == pick(expected["model"])
    gap_hosts = [r[1] for r in model["part3"][0]["rows"] if r[0] == "호스트"]
    item = next(i for i in model["part1"] if i["key"] == MULTI)
    if gap_hosts and item["status"] != "failed":
        assert item["status"] == "partial" and all(h in item["summary"] for h in gap_hosts)
        golden = next(i for i in expected["model"]["part1"] if i["key"] == MULTI)
        assert [line for line in item["summary_lines"] if "점검하지 못함" in line] == [
            line for line in golden["summary_lines"] if "점검하지 못함" in line
        ]
