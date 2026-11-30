"""문서 시험(티켓 #12): 운영 문서는 동작이 없지만 인수 기준은 기계로 확인한다.

원본 test_monthly_log_review_runbook.py(infra-automation 68f1421)를 이 저장소 이름으로 옮기고, Semaphore 템플릿 4종·병행 대조·
근거 조사 문서·공개 저장소 위생(실제 IP·호스트명·계정·메일 없음)을 더했다. 자세한 규칙은 docs/spec/docs.md.
"""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
RUNBOOK = DOCS / "runbooks" / "monthly-log-review.md"
SEMAPHORE = DOCS / "semaphore-setup.md"
PARALLEL = DOCS / "runbooks" / "parallel-comparison.md"
RESEARCH = DOCS / "research" / "log-review-isms-criteria-2026-11.md"
INDEX = DOCS / "INDEX.md"
PUBLIC_DOCS = [RUNBOOK, SEMAPHORE, PARALLEL, RESEARCH, INDEX]


def _text(path: Path = RUNBOOK) -> str:
    return path.read_text(encoding="utf-8")


def _section(title: str, path: Path = RUNBOOK) -> str:
    head = re.search(rf"^(#+) {re.escape(title)}", _text(path), re.M)
    assert head, f"'{title}' 절이 없다"
    level = len(head.group(1))
    match = re.search(rf"^#+ {re.escape(title)}.*?(?=^#{{1,{level}}} |\Z)", _text(path), re.S | re.M)
    assert match
    return match.group(0)


@pytest.mark.spec("DCS-001")
def test_the_runbook_has_the_procedure_the_record_template_and_the_watch_list():
    for title in ("월간 점검 절차", "점검 기록 양식", "관찰 목록"):
        assert _section(title).strip()


@pytest.mark.spec("DCS-001")
def test_the_procedure_follows_the_report_based_order():
    procedure = _section("월간 점검 절차")
    order = (
        "메일 수령",
        "자동 초안 확인",
        "5번 휴가자 대조",
        "2부 정책 검토 기입",
        "최종 판정·소견·조치",
        "3단 서명",
        "서명본 등록",
    )
    positions = [procedure.find(f"**{name}**") for name in order]
    assert all(p >= 0 for p in positions), positions
    assert positions == sorted(positions), "절차 순서가 어긋났다"
    assert procedure.find("점검자 → 정보보호관리자 → 정보보호책임자(CISO)") > 0
    assert len(re.findall(r"^\d+\. ", procedure, re.M)) >= 6


@pytest.mark.spec("DCS-001")
def test_the_supplement_names_the_streams_the_queries_and_how_to_cover_failed_or_unavailable_items():
    supplement = _section("보완 절차")
    for stream in ("security_logs", "system_logs", "backup_logs", "host_status_logs"):
        assert stream in supplement, stream
    assert "SELECT" in supplement
    for word in ("조회 실패", "점검 불가", "미구현", "수동"):
        assert word in supplement, word


@pytest.mark.spec("DCS-001")
def test_the_signed_copy_section_warns_that_a_wrong_upload_cannot_be_removed():
    signed = _section("서명본 등록")
    for word in (
        "지울 수 없다",
        "log_review_signed_run_id",
        "log_review_signed_sha256",
        "sha256sum",
        "register_signed.yml",
    ):
        assert word in signed, word


@pytest.mark.spec("DCS-001")
def test_the_record_template_is_a_fill_in_form_and_says_real_records_stay_private():
    template = _section("점검 기록 양식")
    assert "비공개 노트" in _text() and "비공개 노트" in template
    for field in ("점검 기간", "점검자", "결과", "조치"):
        assert field in template, field


@pytest.mark.spec("DCS-001")
def test_the_watch_list_holds_the_four_unseen_log_kinds_and_the_volume_remeasurement():
    watch = _section("관찰 목록")
    for item in ("HA 상태 변경", "SSL VPN", "웹 필터", "앱 제어", "IPv6", "로그량"):
        assert item in watch, item


@pytest.mark.spec("DCS-001")
def test_the_runbook_uses_this_repository_names_not_host_audit_ones():
    text = _text()
    for name in (
        "log_review_resend_run_id",
        "lr-",
        "site.yml",
        "playbooks/resend_report.yml",
        "playbooks/register_signed.yml",
    ):
        assert name in text, name
    for stale in ("host_audit_", "Host Audit — Monthly", "host_audit.md"):
        assert stale not in text, stale


@pytest.mark.spec("DCS-001")
def test_the_runbook_is_linked_from_the_docs_index():
    assert "runbooks/monthly-log-review.md" in _text(INDEX)
    for linked in (
        "semaphore-setup.md",
        "runbooks/parallel-comparison.md",
        "research/log-review-isms-criteria-2026-11.md",
    ):
        assert linked in _text(INDEX), linked


TEMPLATES = {
    "정기": ("site.yml", "log_review_run_kind", "scheduled", "0 11 1 * *"),
    "수시": ("site.yml", "log_review_run_kind", "on_demand", ""),
    "재발송": ("playbooks/resend_report.yml", "log_review_resend_run_id", "", ""),
    "서명본 등록": ("playbooks/register_signed.yml", "log_review_signed_run_id", "log_review_signed_sha256", ""),
}


@pytest.mark.spec("DCS-002")
@pytest.mark.parametrize("name", list(TEMPLATES))
def test_semaphore_documents_each_of_the_four_templates(name):
    section = _section(f"템플릿: {name}", SEMAPHORE)
    for needle in TEMPLATES[name]:
        assert needle in section, (name, needle)


@pytest.mark.spec("DCS-002")
def test_semaphore_says_inventory_is_static_and_settings_go_in_inventory_vars_and_environment():
    text = _text(SEMAPHORE)
    assert "static" in text and "Environment" in text and "인벤토리 변수" in text
    for secret_env in (
        "LOG_REVIEW_OPENOBSERVE_PASSWORD",
        "LOG_REVIEW_S3_SECRET_KEY",
        "LOG_REVIEW_SMTP_PASSWORD",
        "VAULT_SECRET_ID",
        "LOG_REVIEW_LEGACY_S3_SECRET_KEY",
    ):
        assert secret_env in text, secret_env
    assert "secrets/data/assets/+/credentials/+" in text and "inventory/data/assets/+/endpoints" in text
    assert "log_review_legacy_signed" in text


@pytest.mark.spec("DCS-003")
def test_semaphore_template_playbooks_exist_and_the_signed_template_rejects_on_demand_note():
    for playbook in ("site.yml", "playbooks/resend_report.yml", "playbooks/register_signed.yml"):
        assert (ROOT / playbook).is_file()
        yaml.safe_load((ROOT / playbook).read_text(encoding="utf-8"))
    assert "수시" in _section("템플릿: 서명본 등록", SEMAPHORE) or "on_demand" in _section(
        "템플릿: 서명본 등록", SEMAPHORE
    )


@pytest.mark.spec("DCS-004")
def test_parallel_comparison_lists_the_five_intended_deviations_and_the_comparison_method():
    text = _text(PARALLEL)
    for word in ("같은 기간", "항목별 상태", "행 수", "의도된 이탈"):
        assert word in text, word
    allowed = _section("허용 차이", PARALLEL)
    assert len(re.findall(r"^\d\. \*\*", allowed, re.M)) == 5
    for deviation in ("첫 장 서명란", "별도 메일", "lr-", "계정·주소 입력", "전환기 전월 서명본"):
        assert deviation in allowed, deviation
    assert "결함" in text  # 그 밖의 차이는 결함


@pytest.mark.spec("DCS-005")
def test_the_research_note_is_ported():
    text = _text(RESEARCH)
    assert text.startswith("#") and len(text.splitlines()) > 40


@pytest.mark.spec("DCS-006")
@pytest.mark.parametrize("path", PUBLIC_DOCS, ids=lambda p: p.name)
def test_public_docs_carry_no_infrastructure_details(path):
    text = _text(path)
    ips = re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
    assert all(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.")) for ip in ips), ips
    assert not re.search(r"\bns0\d{3}\b", text), "관리번호(장비 식별)"
    assert not re.search(r"(?i)(password|passwd|token|secret)\s*[:=]\s*\S+", text), "시크릿 값"
    for address in re.findall(r"\b[a-z][a-z0-9_.-]*@([a-z0-9.-]+\.[a-z]{2,})\b", text, re.I):
        assert address.lower() in ("example.com", "example.org", "example.net"), address
    if path == RESEARCH:  # 공개 출처 인용
        return
    hosts = re.findall(r"https?://([A-Za-z0-9.-]+)", text)
    assert all(
        h.endswith(("example.com", "github.com", "claude.com")) or h.startswith(("localhost", "127.")) for h in hosts
    ), hosts
