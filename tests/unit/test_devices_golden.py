"""1부 13번과 장비 관리자 로그인 몫을 golden(원본 68f1421 출력)과 대조한다 (티켓 #7, 골든은 티켓 #3).

판정 함수의 ``ctx``를 직접 만들어 넣는다. 수집 공백 집합은 3부 1번 판정(후속 티켓)이 채우므로 이 시험은 골든의 일별 수집 조회에서
빠진 날이 있는 호스트·장비를 같은 규칙으로 계산해 넣는다. 서버 쪽 판정(1~4·7번 본체)은 다른 티켓의 몫이라 대조하지 않는다.
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import devices
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import result
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results

pytestmark = pytest.mark.devices

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "log_review"
NAMES = ["findings", "clean", "partial_failures", "unconfigured", "all_failed"]
FIELDS = ("kind", "status", "status_label", "verdict", "summary", "columns", "rows")


def _load(kind: str, name: str) -> dict[str, Any]:
    return json.loads((GOLDEN / kind / f"{name}.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _ctx(name: str) -> dict[str, Any]:
    scenario, expected = _load("inputs", name), _load("expected", name)
    meta = scenario["meta"]
    period = review_period(meta["started_at"], meta["timezone"])
    sizes = {q["name"]: q["size"] for q in build_queries(period)}
    uri = []
    for query_name, raw in scenario["responses"].items():
        resp = copy.deepcopy(raw)
        body = resp.get("json")
        if isinstance(body, dict) and "hits_repeat" in body:  # 한도 사례는 다른 묶음의 조회다(이 시험은 쓰지 않는다)
            rep = body.pop("hits_repeat")
            body["hits"] = [dict(rep["row"]) for _ in range(sizes.get(query_name, 0))]
        resp["item"] = {"name": query_name, "size": sizes.get(query_name, 50000)}
        uri.append(resp)
    results = normalize_results(uri, scenario["problem"])
    settings = copy.deepcopy(scenario["settings"])
    if isinstance(settings.get("sources"), dict):
        settings["sources"]["managed_addresses"] = expected["managed_addresses"]
    return {"period": period, "results": results, "settings": settings, "collection_gap": _gap(results, settings)}


def _gap(results: dict[str, Any], settings: dict[str, Any]) -> set[str]:
    """일별 수집 조회에서 점검 기간의 날짜가 하나라도 빠진 대상(원본 3부 1번 판정과 같은 규칙: 장비는 두 조회가 모두 ok일 때만)."""
    days = {f"2026-10-{d:02d}" for d in range(1, 32)}
    targets = settings["collection_targets"]

    def missing(names: list[str], queries: list[str]) -> set[str]:
        if not all(results[q]["ok"] for q in queries):
            return set()
        seen: dict[str, set[str]] = {}
        for q in queries:
            for h in results[q]["hits"]:
                seen.setdefault(h["name"], set()).add(h["day"])
        return {n for n in names if seen.get(n, set()) != days}

    return missing(targets["hosts"], ["collection_hosts_daily"]) | missing(
        targets["devices"], ["collection_switch_daily", "collection_fortigate_daily"]
    )


def _expected_item(name: str, no: int) -> dict[str, Any]:
    return next(i for i in _load("expected", name)["model"]["part1"] if i["no"] == no)


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.spec("DEV-003")
def test_item_13_matches_the_golden_status_and_table(name):
    got = devices.judge_command_burst(_ctx(name))
    want = _expected_item(name, 13)
    assert got["status"] == want["status"]
    assert got["verdict"] == want["verdict"]
    assert got["summary"] == want["summary"]
    assert (got["columns"], got["rows"]) == (want["columns"], want["rows"])
    assert got["criterion"] == want["criterion"]


@pytest.mark.parametrize("name", [n for n in NAMES if n != "unconfigured"])
@pytest.mark.parametrize("no", [1, 2, 3, 4, 7, 12])
@pytest.mark.spec("DEV-003")
def test_device_admin_login_sections_match_the_golden(name, no):
    key = _expected_item(name, no)["key"]
    got = devices.EXTENDS[key](_ctx(name), result("auto", "이상 없음"))["sections"]
    want = _expected_item(name, no)["sections"]
    assert [{f: s[f] for f in FIELDS} for s in got] == [{f: s[f] for f in FIELDS} for s in want]


def test_without_device_settings_the_golden_had_no_sections_but_now_the_reason_is_shown():
    """의도된 이탈(AC4): 원본은 장비 설정이 없으면 장비 몫을 조용히 생략했다. 이제는 점검 불가(사유)로 나온다."""
    assert _expected_item("unconfigured", 1)["sections"] == []
    got = devices.EXTENDS["part1.unauthorized_account"](_ctx("unconfigured"), result("auto", "이상 없음"))
    assert [s["status_label"] for s in got["sections"]] == ["점검 불가(장비 그룹 비어 있음)"] * 2
