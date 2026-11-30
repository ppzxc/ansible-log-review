"""1부 6·7번을 golden(원본 68f1421 출력)과 맞춘다. 입력 풀이는 test_log_status_golden과 같다."""

import pytest

from tests.unit.test_log_status_golden import FIELDS, SCENARIOS, _load, _model

RELOGIN = "part1.relogin_from_managed_host"
UNAUTHORIZED = "part1.unauthorized_source"


def _pick(model, key, fields):
    item = next(i for i in model["part1"] if i["key"] == key)
    return {k: item[k] for k in fields}


@pytest.mark.spec("SCE-009")
@pytest.mark.parametrize("name", SCENARIOS)
def test_item_6_matches_the_golden_status_and_table(name):
    inputs, expected = _load(name)
    assert _pick(_model(inputs, expected), RELOGIN, FIELDS) == _pick(expected["model"], RELOGIN, FIELDS)


@pytest.mark.spec("SCE-009")
@pytest.mark.parametrize("name", SCENARIOS)
def test_item_7_matches_the_golden_table_and_its_own_summary_lines(name):
    inputs, expected = _load(name)
    # 요약·상태는 장비 관리자 로그인 줄(장비 티켓 몫)이 함께 영향을 줘, 그 줄을 뺀 나머지만 비교한다.
    fields = [f for f in FIELDS if f not in ("summary_lines", "status", "status_label")]
    got, want = _model(inputs, expected), expected["model"]
    assert _pick(got, UNAUTHORIZED, fields) == _pick(want, UNAUTHORIZED, fields)
    own = lambda m: [  # noqa: E731
        ln for ln in _pick(m, UNAUTHORIZED, ["summary_lines"])["summary_lines"] if not ln.startswith("장비 관리자")
    ]
    assert own(got) == own(want)
