"""1부 나머지(점검 불가 항목)와 2부 빈 표(Spec #1 / Ticket #8). 모델은 golden(원본 68f1421)과, HTML은 원본 렌더 시험과 맞춘다."""

import json
import re
from html.parser import HTMLParser
from pathlib import Path

import jinja2
import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "collections/ansible_collections/ppzxc/log_review/roles/report/templates"
GOLDEN = ROOT / "tests/golden/log_review/expected"
SCENARIOS = ["findings", "clean", "partial_failures", "unconfigured", "all_failed"]
TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"
NOT_COLLECTED_NOS = [8, 9, 10, 11, 14, 15, 16, 17, 18, 19]
NOT_COLLECTED = "점검 불가(애플리케이션 접속기록·업무 기록 미수집)"
# golden과 같아야 하는 항목 필드(결과 표 포함). 이 티켓 범위는 판정 입력과 무관하다.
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


def _model():
    meta = {
        "run_id": "lr-20261031T220005Z",
        "run_kind": "scheduled",
        "started_at": STARTED,
        "generated_at": "2026-10-31T22:10:00Z",
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": {"collection_targets": {"hosts": ["host-a"], "devices": []}},
    }
    return build_model({}, meta)


def _scope(model):
    items = [i for i in model["part1"] if i["no"] in NOT_COLLECTED_NOS] + model["part2"]
    return [{k: i[k] for k in FIELDS} for i in items]


@pytest.mark.parametrize("name", SCENARIOS)
def test_the_items_of_this_ticket_match_the_golden_status_and_tables(name):
    golden = json.loads((GOLDEN / f"{name}.json").read_text(encoding="utf-8"))["model"]
    wanted = [i for i in golden["part1"] if i["no"] in NOT_COLLECTED_NOS] + golden["part2"]
    assert _scope(_model()) == [{k: i[k] for k in FIELDS} for i in wanted]


def test_the_reason_text_of_the_not_collected_items_is_the_original_wording():
    m = _model()
    assert {i["status_label"] for i in m["part1"] if i["no"] in NOT_COLLECTED_NOS} == {NOT_COLLECTED}


@pytest.fixture(scope="module")
def rendered():
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False, undefined=jinja2.StrictUndefined
    )
    return env.get_template("report.html.j2").render(log_review_model=_model())


class _Items(HTMLParser):
    def __init__(self):
        super().__init__()
        self.items = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "data-part" in a:
            self.items.append((a["data-part"], int(a["data-no"])))
        if a.get("class", "").startswith("policy-item"):
            self.items.append(("2", int(a["data-no"])))


def test_the_19_and_9_items_are_printed_in_form_order_with_titles(rendered):
    p = _Items()
    p.feed(rendered)
    assert [n for part, n in p.items if part == "1"] == list(range(1, 20))
    assert [n for part, n in p.items if part == "2"] == list(range(1, 10))
    model = _model()
    for item in model["part1"] + model["part2"]:
        assert item["title"] in rendered
    assert rendered.count(NOT_COLLECTED) == len(NOT_COLLECTED_NOS)


def test_part2_is_an_empty_table_for_people_to_fill(rendered):
    part2 = rendered.split("2부 보안시스템 정책 적정성 검토 (9개 항목)")[1].split("3부 로그 관리 상태</h2>")[0]
    assert part2.count('class="policy-item"') == 9
    cells = re.findall(r'<td class="(?:blank )?(?:final-verdict|remarks|action)">(.*?)</td>', part2)
    assert len(cells) == 27
    assert set(cells) == {""}
    assert "점검자가 채우는 빈 표" in part2


def test_the_report_is_self_contained_a4_without_external_resources(rendered):
    assert "@page { size: A4" in rendered
    assert not re.search(r'(src|href)\s*=\s*["\']?(https?:)?//', rendered)
    assert "<script" not in rendered


def test_the_status_legend_explains_the_five_statuses_in_plain_words(rendered):
    for meaning in (
        "서버가 기준대로 끝까지 점검함",
        "사람이 명단·화면과 직접 대조",
        "필요한 기록이 없어 점검하지 못함(이상 없음이 아님)",
    ):
        assert meaning in rendered


def test_the_footnote_says_what_the_item_numbers_are_and_names_no_internal_document_number(rendered):
    assert "회사 '로그·보안정책 검토결과 대장' 양식의 항목 번호" in rendered
    assert "AK-0" not in rendered


def test_a_list_cell_is_a_bullet_list_and_a_missing_record_is_marked_no_record():
    model = _model()
    model["part1"][0].update(columns=["호스트", "날짜"], rows=[["host-a", ["10-01", "10-02"]], ["host-b", "기록 없음"]])
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False, undefined=jinja2.StrictUndefined
    )
    html = env.get_template("report.html.j2").render(log_review_model=model)
    assert '<ul class="dt"><li>10-01</li><li>10-02</li></ul>' in html
    assert '<td class="nodata">기록 없음</td>' in html
