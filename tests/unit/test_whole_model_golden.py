"""전체 모델 golden: 모든 판정을 켠 build_model의 34개 항목(1부 19·2부 9·3부 6)을 원본 68f1421 출력과 항목별로 대조한다.

비교 칸은 상태·상태 문구·판정·요약. 다르면 아래 DEVIATIONS에 이름(D4~D6)과 함께 적힌 차이뿐이어야 한다. 적히지 않은 차이는 결함이다.
D1~D3(서명란·메일·실행 ID)은 항목 칸이 아니라 모델 머리·파일 이름의 차이라 여기에 나오지 않는다.
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import signed
from ansible_collections.ppzxc.log_review.plugins.module_utils.accounts import account_hosts
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results

pytestmark = pytest.mark.devices  # 장비 몫(EXTENDS)까지 켠 전체 모델

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "log_review"
SCENARIOS = ["findings", "clean", "partial_failures", "unconfigured", "all_failed"]
FIELDS = ("status", "status_label", "verdict", "summary")

EMPTY_DEVICES = "장비 관리자 로그인 — FortiGate: 점검 불가(장비 그룹 비어 있음), 스위치: 점검 불가(장비 그룹 비어 있음)"
# (시나리오, 부, 번호) -> {칸: (이름, 원본 값, 새 값)}
DEVIATIONS: dict[tuple[str, int, int], dict[str, tuple[str, str, str]]] = {}


def _d6(part: int, no: int, base: str, **more: tuple[str, str, str]) -> None:
    new = f"{base} · {EMPTY_DEVICES}" if base else EMPTY_DEVICES
    DEVIATIONS[("unconfigured", part, no)] = {"summary": ("D6", base, new), **more}


_PI = " · 개인정보처리시스템 표시: 미지정"
_d6(
    1,
    1,
    "로그인 성공한 호스트·계정 조합 3개 중 등록된 관리 계정 밖 2개 · 서버에 없는 계정으로 시도한 로그인 0건(호스트 0대, 이 항목의 판정에는 넣지 않음)"
    + _PI,
    status=("D4", "auto", "partial"),
    status_label=("D4", "자동 점검", "일부 자동(등록 계정 미선언: node-a01, node-a09)"),
)
_d6(
    1,
    2,
    "실패가 있는 호스트·계정 0개 중 기준 이상 0" + _PI,
    status=("D6", "auto", "partial"),
    status_label=("D6", "자동 점검", "일부 자동"),
)
_d6(1, 3, "업무시간 외 로그인 0건(호스트·계정 0개)" + _PI)
_d6(1, 4, "업무시간 외 권한 사용·변경 0건(자동화 0건), 행 0" + _PI)
_d6(1, 7, "")
_d6(1, 12, "")
DEVIATIONS[("unconfigured", 3, 6)] = {
    "status_label": ("D5", "점검 불가(전월 정기 실행 없음)", "점검 불가(기준 없음(첫 정기 실행))"),
    "summary": ("D5", "전월 서명본: 전월 정기 실행 없음", "전월 서명본: 기준 없음(첫 정기 실행)"),
}


def _load(kind: str, name: str) -> dict[str, Any]:
    return json.loads((GOLDEN / kind / f"{name}.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _results(inputs: dict[str, Any], period: dict[str, Any]) -> dict[str, Any]:
    sizes = {q["name"]: q["size"] for q in build_queries(period)}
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


def _model(name: str) -> dict[str, Any]:
    d, expected = _load("inputs", name), _load("expected", name)
    meta = d["meta"]
    period = review_period(meta["started_at"], meta["timezone"])
    # 원본의 접속 해석 결과를 새 입력으로 옮긴다(test_accounts_golden과 같다).
    sources = {h: {**s, "accounts": s["accounts"] if s["resolved"] else None} for h, s in d["account_sources"].items()}
    listed = {a["host"]: [x["name"] for x in a["accounts"]] for a in d["asset_inventory_hosts"] if a["collected"]}
    settings = copy.deepcopy(d["settings"])
    settings["accounts"] = {**settings["accounts"], "hosts": account_hosts(sources, listed)}
    if isinstance(settings.get("sources"), dict):
        settings["sources"]["managed_addresses"] = expected["managed_addresses"]
    prev = d["previous_signed"]
    settings["previous_signed_copy"] = signed.previous_lookup(prev["history"], meta, prev["response"], meta["timezone"])
    return build_model(_results(d, period), {**meta, "period": period, "settings": settings})


@pytest.mark.parametrize("name", SCENARIOS)
def test_all_34_items_match_the_golden_except_the_named_deviations(name: str) -> None:
    mine, gold = _model(name), _load("expected", name)["model"]
    seen = set()
    for part in (1, 2, 3):
        assert [i["no"] for i in mine[f"part{part}"]] == [i["no"] for i in gold[f"part{part}"]]
        for got, want in zip(mine[f"part{part}"], gold[f"part{part}"], strict=True):
            known = DEVIATIONS.get((name, part, got["no"]), {})
            for field in FIELDS:
                if field in known:
                    label, old, new = known[field]
                    assert (want[field], got[field]) == (old, new), (label, part, got["no"], field)
                    seen.add((part, got["no"], field))
                else:
                    assert got[field] == want[field], (part, got["no"], field)
    assert seen == {(p, n, f) for (s, p, n), fs in DEVIATIONS.items() if s == name for f in fs}
