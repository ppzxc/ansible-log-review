"""1부 1~5번을 golden(원본 68f1421의 5개 시나리오)과 맞춘다: 상태·판정·결과 표·요약·판단 기준 전부.

차이는 의도된 이탈 4(계정을 모르는 호스트의 1번은 '일부 자동(등록 계정 미선언)')와 휴일 목록 위치 안내 문구뿐이다.
"""

import json
from pathlib import Path
from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.accounts import account_hosts
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results

pytestmark = pytest.mark.devices

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "log_review"
SCENARIOS = ["findings", "clean", "partial_failures", "unconfigured", "all_failed"]
NOS = (1, 2, 3, 4, 5)
FIELDS = (
    "key",
    "status",
    "status_label",
    "verdict",
    "verdict_note",
    "summary_lines",
    "columns",
    "rows",
    "method",
    "sections",
)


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
    out = {k: item[k] for k in FIELDS}
    # 휴일 목록의 위치 안내만 다르다(role 기본값 -> 인벤토리 변수·기준 목록 문서, 휴일 값을 저장소에서 뺀 결과).
    out["criterion"] = item["criterion"].split("공휴일은 판정에 반영되지 않음")[0]
    return out


@pytest.mark.parametrize("name", SCENARIOS)
def test_items_1_to_5_match_the_golden_status_and_tables(name: str) -> None:
    mine = {i["no"]: i for i in _model(name)["part1"] if i["no"] in NOS}
    gold = {i["no"]: i for i in _golden(name)["model"]["part1"] if i["no"] in NOS}
    for no in NOS:
        if name == "unconfigured" and no == 1:
            continue  # 의도된 이탈 4: 아래 시험
        want, got = _own(gold[no]), _own(mine[no])
        if name == "unconfigured":
            # 이 시나리오는 장비 설정이 없다. 장비 몫(devices.py)은 그때 '점검 불가(장비 그룹 비어 있음)'를 덧붙이지만 golden은
            # 아무것도 붙이지 않는다(장비 티켓 몫). 서버 몫(표·판정·기준)만 본다.
            for k in ("status", "status_label", "summary_lines", "sections"):
                want.pop(k)
                got.pop(k)
        assert got == want, (name, no)


@pytest.mark.spec("ACC-003")
def test_deviation_4_unconfigured_hosts_make_item_1_partial_with_the_reason() -> None:
    mine = next(i for i in _model("unconfigured")["part1"] if i["no"] == 1)
    gold = next(i for i in _golden("unconfigured")["model"]["part1"] if i["no"] == 1)
    assert gold["status_label"] == "자동 점검"  # 원본: 목록을 모르는 호스트도 자동 점검
    assert mine["status_label"] == "일부 자동(등록 계정 미선언: node-a01, node-a09)"
    assert mine["rows"] == gold["rows"] and mine["verdict"] == gold["verdict"]  # 같은 행이 남는다
