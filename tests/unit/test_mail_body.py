"""메일 본문(대시보드): 표와 인라인 style만 쓰고, 상태 카드·확인 필요 항목·3부 상태가 한눈에 보이며 A4 한 장에 들어간다."""

import re
from pathlib import Path

import jinja2
import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils.summary import mail_document, run_summary

TEMPLATES = (
    Path(__file__).resolve().parents[2] / "collections/ansible_collections/ppzxc/log_review/roles/deliver/templates"
)
RUN = {"run_id": "lr-20261031T220005Z", "run_kind": "scheduled", "started_at": "2026-10-31T22:00:05Z"}
REPORT = {"file_name": "log-review-lr-20261031T220005Z.html", "sha256": "a" * 64, "size": 1234}
LABELS = {
    "auto": "자동 점검",
    "partial": "일부 자동",
    "manual": "사람 대조",
    "unavailable": "점검 불가",
    "failed": "조회 실패",
}


def _model(attention: int = 2, limit: int = 5) -> dict:
    return {
        "period": {"label": "2026-10-01 00:00 ~ 2026-10-31 24:00 (KST)"},
        "counts": [
            {"key": k, "label": v, "count": n} for (k, v), n in zip(LABELS.items(), (11, 4, 9, 3, 2), strict=True)
        ],
        "dashboard": {
            "attention_limit": limit,
            "attention": [
                {"part": 1, "no": n, "title": f"확인 항목 {n}", "summary": "203.0.113.9 admin"}
                for n in range(1, attention + 1)
            ],
            "part3": [
                {"no": 1, "title": "보존 기간", "status": "auto", "status_label": "자동 점검", "verdict": "이상 없음"},
                {
                    "no": 2,
                    "title": "수집 공백",
                    "status": "failed",
                    "status_label": "조회 실패",
                    "verdict": "확인 필요",
                },
            ],
            "unchecked_part1": [4, 9],
        },
    }


def _render(model: dict | None, report: dict | None = REPORT, problem: str = "") -> str:
    doc = mail_document(run_summary(model, RUN, report, problem), "S3 log-review/2026-10/lr-20261031T220005Z/")
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=False)
    return env.get_template("mail_body.html.j2").render(log_review_mail_doc=doc)


@pytest.mark.spec("MAI-015")
def test_the_mail_body_is_a_dashboard_with_cards_attention_part3_and_unchecked_items():
    html = _render(_model())
    for label, count in (("자동 점검", 11), ("일부 자동", 4), ("사람 대조", 9), ("점검 불가", 3), ("조회 실패", 2)):
        assert re.search(rf">{count}</div>\s*<div[^>]*>{label}<", html), label  # 카드마다 이름과 건수
    assert "확인 항목 1" in html and "확인 항목 2" in html
    assert "보존 기간" in html and "수집 공백" in html and "조회 실패" in html
    assert "4" in html and "점검하지 못한" in html
    assert "a" * 64 in html and "lr-20261031T220005Z" in html and "정기" in html
    assert "203.0.113.9" not in html  # 항목 요약문(계정·출발지)은 본문에 없다


@pytest.mark.spec("MAI-015")
def test_the_mail_body_caps_attention_rows_and_says_how_many_more():
    html = _render(_model(attention=9, limit=5))
    assert "확인 항목 5" in html and "확인 항목 6" not in html
    assert "외 4건" in html


@pytest.mark.spec("MAI-015")
def test_the_mail_body_uses_only_tables_and_inline_styles():
    html = _render(_model())
    assert not re.search(r"<(style|img|svg|script|link)\b", html, re.I)
    assert "<table" in html and 'style="' in html


@pytest.mark.spec("MAI-015")
def test_a_failed_report_still_gives_a_dashboard_page_that_says_why():
    html = _render(None, None, "작성 중단: [RPT-001]")
    assert "보고서 작성 실패" in html and "RPT-001" in html


@pytest.mark.spec("MAI-015")
def test_the_worst_case_mail_body_fits_one_a4_page():
    """확인 필요 상한·3부 6행·점검하지 못한 1부 19건이어도 A4 한 장. weasyprint가 없으면 건너뛴다(선택 도구)."""
    weasyprint = pytest.importorskip("weasyprint", reason="A4 쪽 나눔 확인용 선택 도구(weasyprint)가 없다")
    model = _model(attention=9, limit=5)
    model["dashboard"]["unchecked_part1"] = list(range(1, 20))
    model["dashboard"]["part3"] = [
        {"no": n, "title": f"3부 항목 {n}", "status": "auto", "status_label": "자동 점검", "verdict": "이상 없음"}
        for n in range(1, 7)
    ]
    html = _render(model).replace("<head>", "<head><style>@page{size:A4;margin:10mm}</style>", 1)
    assert len(weasyprint.HTML(string=html).render().pages) == 1
