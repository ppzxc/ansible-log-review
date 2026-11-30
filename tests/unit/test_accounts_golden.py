"""1부 1~5번을 golden(원본 68f1421의 5개 시나리오)과 맞춘다.

golden의 수집 공백 호스트(3부 몫)와 장비 관리자 줄(장비 티켓 몫)은 이 티켓 범위 밖이라 비교에서 뺀다. 상태는 그 둘이 섞이지
않는 항목(5번, 조회 실패)만 같게 본다. 의도된 이탈 4(계정을 모르는 호스트의 1번은 '일부 자동(등록 계정 미선언)')는 따로 확인한다.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.accounts import NOTE_GAP, account_hosts
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "log_review"
SCENARIOS = ["findings", "clean", "partial_failures", "unconfigured", "all_failed"]
NOS = (1, 2, 3, 4, 5)


def _inputs(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((GOLDEN / "inputs" / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _model(name: str) -> dict[str, Any]:
    d = _inputs(name)
    period = review_period(d["meta"]["started_at"], d["meta"]["timezone"])
    sizes = {q["name"]: q["size"] for q in build_queries(period)}
    uri = [{"item": {"name": n, "size": sizes.get(n, 0)}, **resp} for n, resp in d["responses"].items()]
    results = normalize_results(uri, d.get("problem", ""))
    # 원본의 접속 해석 결과를 새 입력으로 옮긴다: 선언이 없으면(resolved=False) accounts=None, 에이전트만 설치된 호스트의 허용 계정은
    # 기준 목록 문서의 호스트별 목록(원본의 Asset Inventory 계정)에서 온다.
    sources = {h: {**s, "accounts": s["accounts"] if s["resolved"] else None} for h, s in d["account_sources"].items()}
    listed = {a["host"]: [x["name"] for x in a["accounts"]] for a in d["asset_inventory_hosts"] if a["collected"]}
    settings = dict(d["settings"])
    settings["accounts"] = {**settings["accounts"], "hosts": account_hosts(sources, listed)}
    meta = {**d["meta"], "period": period, "settings": settings}
    return build_model(results, meta)


def _golden(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((GOLDEN / "expected" / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _own(item: dict[str, Any]) -> dict[str, Any]:
    """이 티켓 범위의 필드. 수집 공백 행·비고와 장비 관리자·공백 요약 줄은 뺀다."""
    rows = []
    for row in item["rows"]:
        notes = [n for n in str(row[-1]).split("; ") if n and n != NOTE_GAP]
        if row[-1] == NOTE_GAP and row[1] == "기록 없음":
            continue
        rows.append([*row[:-1], "; ".join(notes)])
    lines = [
        ln
        for ln in item["summary_lines"]
        if not ln.startswith(("장비 관리자 로그인", "점검 기간 중 로그가 없는 날이 있는"))
    ]
    return {
        "key": item["key"],
        # 휴일 목록의 위치 안내만 다르다(role 기본값 -> 인벤토리 변수·기준 목록 문서, 휴일 값을 저장소에서 뺀 결과).
        "criterion": item["criterion"].split("공휴일은 판정에 반영되지 않음")[0],
        "method": item["method"],
        "verdict": item["verdict"] if item["status"] != "failed" else "",
        "columns": item["columns"] if rows else [],
        "rows": rows,
        "lines": [ln for ln in lines if not ln.startswith("개인정보처리시스템에 해당하는 행")],
    }


@pytest.mark.parametrize("name", SCENARIOS)
def test_items_1_to_5_match_the_golden_tables_and_criteria(name: str) -> None:
    mine = {i["no"]: i for i in _model(name)["part1"] if i["no"] in NOS}
    gold = {i["no"]: i for i in _golden(name)["model"]["part1"] if i["no"] in NOS}
    for no in NOS:
        if name == "unconfigured" and no == 1:
            continue  # 의도된 이탈 4
        # 개인정보처리시스템 칸(rows)은 그대로 비교한다. 조회 실패 항목은 판정 열을 비운다.
        assert _own(mine[no]) == _own(gold[no]), (name, no)


@pytest.mark.spec("ACC-003")
def test_deviation_4_unconfigured_hosts_make_item_1_partial_with_the_reason() -> None:
    mine = next(i for i in _model("unconfigured")["part1"] if i["no"] == 1)
    gold = next(i for i in _golden("unconfigured")["model"]["part1"] if i["no"] == 1)
    assert gold["status_label"] == "자동 점검"  # 원본: 목록을 모르는 호스트도 자동 점검
    assert mine["status_label"] == "일부 자동(등록 계정 미선언: node-a01, node-a09)"
    assert [r[:3] for r in mine["rows"]] == [r[:3] for r in gold["rows"]]  # 같은 행이 남는다


@pytest.mark.spec("ACC-010")
@pytest.mark.parametrize("name", SCENARIOS)
def test_item_5_and_failures_have_the_golden_status(name: str) -> None:
    mine = {i["no"]: i for i in _model(name)["part1"]}
    gold = {i["no"]: i for i in _golden(name)["model"]["part1"]}
    assert mine[5]["status_label"] == gold[5]["status_label"]
    for no in (1, 2, 3, 4):
        if gold[no]["status"] == "failed":
            assert mine[no]["status_label"] == gold[no]["status_label"], (name, no)
