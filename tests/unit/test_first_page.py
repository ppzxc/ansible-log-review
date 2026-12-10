"""첫 장 모델(대시보드 + 3단 서명란)과 A4 HTML 렌더링. 템플릿은 jinja2로 직접 그린다(ansible-playbook 없이)."""

import re
from html.parser import HTMLParser
from pathlib import Path

import jinja2
import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "collections/ansible_collections/ppzxc/log_review/roles/report/templates"
TZ = "Asia/Seoul"
STARTED = "2026-10-31T22:00:05Z"
T0 = 1792026000 * 1000000
S = 1000000
REFERENCE = {"normal_sources": [{"address": "203.0.113.10", "name": "office"}]}
DEFAULT_ROLES = ["점검자", "정보보호관리자", "정보보호책임자(CISO)"]


def _minute(user, source, first):
    return {"user_name": user, "source_address": source, "first_us": first, "last_us": first, "logins": 1}


def _model(minutes=None, signoff_roles=None):
    ok = {"ok": True, "hits": minutes or [], "error": ""}
    meta = {
        "run_id": "lr-20261031T220005Z",
        "run_kind": "scheduled",
        "started_at": STARTED,
        "generated_at": "2026-10-31T22:10:00Z",
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": {"sources": {"reference": REFERENCE}},
    }
    if signoff_roles is not None:
        meta["signoff_roles"] = signoff_roles
    return build_model({"source_login_minutes": ok}, meta)


# ------------------------------------------------------------------ 모델


@pytest.mark.spec("RPT-006")
def test_the_signoff_has_three_default_roles_and_every_blank_is_empty():
    sign = _model()["signoff"]
    assert [s["role"] for s in sign] == DEFAULT_ROLES
    assert all(s["name"] == s["signature"] == s["date"] == "" for s in sign)


@pytest.mark.spec("RPT-007")
def test_the_signoff_roles_can_be_overridden_by_setting():
    assert [s["role"] for s in _model(signoff_roles=["A", "B"])["signoff"]] == ["A", "B"]


@pytest.mark.spec("RPT-007")
@pytest.mark.parametrize("bad", [[], ["a", "b", "c", "d"], "점검자", ["a", ""], ["a", "  "], ["a", 1], None])
def test_signoff_roles_must_be_one_to_three_non_empty_strings(bad):
    if bad is None:  # 값이 없으면 기본값이다
        assert [s["role"] for s in _model(signoff_roles=bad)["signoff"]] == DEFAULT_ROLES
        return
    with pytest.raises(ValueError, match="log_review_signoff_roles"):
        _model(signoff_roles=bad)


@pytest.mark.spec("RPT-007")
def test_the_footer_names_the_signing_order_from_the_configured_roles():
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False)
    html = env.get_template("report.html.j2").render(log_review_model=_model(signoff_roles=["갑", "을"]))
    found = re.search(r'<p class="foot">(.*?)</p>', html, re.S)
    assert found
    foot = found.group(1)
    assert "갑 → 을 순으로 서명" in foot and "정보보호관리자" not in foot


def test_the_dashboard_lists_findings_unchecked_items_and_part3_status():
    m = _model([_minute("alice", "203.0.113.10", T0), _minute("alice", "192.0.2.77", T0 + 30 * S)])
    d = m["dashboard"]
    assert [(a["part"], a["no"]) for a in d["attention"]] == [(1, 12)]
    assert d["attention"][0]["summary"].startswith("해당 1건(계정 1개)")
    assert 12 not in d["unchecked_part1"]
    assert d["unchecked_part1"][0] == 1 and 8 in d["unchecked_part1"]
    assert [p["no"] for p in d["part3"]] == list(range(1, 7))
    assert d["part3"][5]["status_label"] == "점검 불가(전월 서명본 확인 안 함)"
    assert [c["count"] for c in d["cards"]] == [c["count"] for c in m["counts"]]


def test_a_clean_run_has_no_attention_items():
    assert _model()["dashboard"]["attention"] == []


# ------------------------------------------------------------------ HTML


class _Page(HTMLParser):
    """첫 장 구역과 결재 구역의 위치, 사람 칸 셀의 내용을 모은다."""

    def __init__(self):
        super().__init__()
        self.order = []
        self.stack = []
        self.first_page_children = set()
        self.cells = []

    def handle_starttag(self, tag, attrs):
        cls = dict(attrs).get("class", "")
        self.stack.append((tag, cls, ""))
        for c in cls.split():
            self.order.append(c)
            if self.in_first_page() and c in ("dash", "sign"):
                self.first_page_children.add(c)

    def in_first_page(self):
        return any("first-page" in cls.split() for _, cls, _ in self.stack)

    def handle_endtag(self, tag):
        while self.stack:
            t, cls, text = self.stack.pop()
            if cls and t == "td":
                self.cells.append((cls, text.strip()))
            if t == tag:
                break

    def handle_data(self, data):
        if self.stack:
            t, cls, text = self.stack[-1]
            self.stack[-1] = (t, cls, text + data)


@pytest.fixture(scope="module")
def rendered():
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False, undefined=jinja2.StrictUndefined
    )
    m = _model([_minute("alice", "203.0.113.10", T0), _minute("alice", "192.0.2.77", T0 + 30 * S)])
    return env.get_template("report.html.j2").render(log_review_model=m)


@pytest.fixture(scope="module")
def page(rendered):
    p = _Page()
    p.feed(rendered)
    return p


@pytest.mark.spec("RPT-007")
def test_the_dashboard_and_the_signoff_are_on_the_same_first_a4_sheet(page):
    assert page.first_page_children == {"dash", "sign"}


def test_the_first_sheet_is_closed_by_a_page_break_before_part_one(rendered):
    first, rest = rendered.split('class="pb"', 1)
    assert 'class="dash"' in first and 'class="sign"' in first
    assert "로그 검토" in rest and "로그 검토" not in first


@pytest.mark.spec("RPT-007")
def test_there_is_no_approval_block_on_the_last_page(page, rendered):
    assert "approval" not in page.order
    assert rendered.rstrip().endswith("</html>")
    assert rendered.count('class="sign"') == 1


def test_the_signoff_has_three_header_cells_with_blank_name_signature_and_date(rendered):
    head = re.search(r'<table class="sign">(.*?)</table>', rendered, re.S)
    assert head
    body = head.group(1)
    assert re.findall(r"<th>(.*?)</th>", body) == DEFAULT_ROLES
    for cls in ("sign-name", "sign-signature", "sign-date"):
        cells = re.findall(rf'<td class="{cls}"[^>]*>(.*?)</td>', body)
        assert len(cells) == 3 and all(c.strip() == "" for c in cells), cls


@pytest.mark.spec("RPT-006")
def test_the_people_columns_of_every_item_are_empty_in_the_html(page):
    # 방화벽 정책 검토(2부) 표만 사람이 쓰는 칸이 있다.
    cells = [(c, t) for c, t in page.cells if c in ("final-verdict", "remarks", "action")]
    assert len(cells) == 3 * 9  # 9개 정책 항목 × 3개 칸
    assert all(t == "" for _, t in cells)


def test_the_dashboard_shows_cards_attention_part3_and_unchecked_items(rendered):
    first = rendered.split('class="pb"', 1)[0]
    assert first.count('class="card ') == 5
    assert "확인이 필요한 항목" in first and "로그 관리 상태" in first and "점검하지 못한 항목" in first
    assert "해당 1건(계정 1개)" in first


@pytest.mark.spec("SGN-001")
def test_the_first_sheet_has_one_line_about_last_months_signed_copy():
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False, undefined=jinja2.StrictUndefined
    )
    meta = {
        "run_id": "lr-20261031T220005Z",
        "run_kind": "scheduled",
        "started_at": STARTED,
        "generated_at": "2026-10-31T22:10:00Z",
        "timezone": TZ,
        "period": review_period(STARTED, TZ),
        "settings": {"previous_signed_copy": {"state": "first_run", "reason": "기준 없음(첫 정기 실행)"}},
    }
    model = build_model({}, meta)
    assert model["dashboard"]["previous_signed"] == "전월 서명본: 기준 없음(첫 정기 실행)"
    first = env.get_template("report.html.j2").render(log_review_model=model).split('class="pb"', 1)[0]
    assert "전월 서명본: 기준 없음(첫 정기 실행)" in first


@pytest.mark.spec("RPT-007")
def test_the_first_sheet_caps_attention_rows_and_summary_length_so_it_cannot_overflow(rendered):
    """렌더러 없이도 지키는 구조적 상한(docs/spec/rendering.md): 확인 필요 5건·요약 80자, 나머지는 '외 N건'."""
    d = _model()["dashboard"]
    assert (d["attention_limit"], d["summary_limit"]) == (5, 80)
    d["attention"] = [{"part": 1, "no": n, "title": "t", "summary": "가" * 200} for n in range(1, 10)]
    m = _model()
    m["dashboard"]["attention"] = d["attention"]
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False)
    first = env.get_template("report.html.j2").render(log_review_model=m).split('class="pb"', 1)[0]
    rows = re.findall(r'<td class="small">(.*?)</td>', first)
    assert len(rows) == 5 and all(len(r) == 80 for r in rows)
    assert "외 4건은 본문을 본다" in first


# ------------------------------------------------------------------ 실제 A4 쪽 나눔(선택: weasyprint가 있을 때만)


def test_worst_case_first_sheet_fits_one_a4_page():
    """가장 나쁜 경우(확인 필요 9건·100자 요약, 3부 6행, 서명 3칸)에도 1쪽에 대시보드와 서명란이 있고 본문은 2쪽부터다.

    weasyprint가 없으면 건너뛴다(CI 필수 의존이 아니다). 확인: ``uv run --with weasyprint pytest tests/unit/test_first_page.py``.
    """
    weasyprint = pytest.importorskip("weasyprint", reason="A4 쪽 나눔 확인용 선택 도구(weasyprint)가 없다")
    m = _model()
    m["dashboard"]["attention"] = [
        {"part": 1, "no": n, "title": "업무시간 외 로그인 확인 항목 제목이 긴 경우", "summary": "가" * 100}
        for n in range(1, 10)
    ]
    m["dashboard"]["unchecked_part1"] = list(range(1, 20))
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False)
    pages = weasyprint.HTML(string=env.get_template("report.html.j2").render(log_review_model=m)).render().pages

    def classes(page):
        return {
            c
            for b in page._page_box.descendants()
            for c in (getattr(b.element, "get", lambda *_: "")("class") or "").split()
        }

    assert {"dash", "sign"} <= classes(pages[0])
    assert not {"guide", "item"} & classes(pages[0])
    assert "guide" in classes(pages[1])
