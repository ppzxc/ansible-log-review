"""장비 설정의 출처: 장비 목록은 인벤토리, 파싱 기본값은 원본, 저장소에는 실제 관리번호가 없다."""

import re
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.devices

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "collections/ansible_collections/ppzxc/log_review/roles/report"


def _defaults() -> dict:
    return dict(yaml.safe_load((REPORT / "defaults/main.yml").read_text(encoding="utf-8")))


@pytest.mark.spec("DEV-005")
def test_the_device_parsing_default_is_the_original_and_no_device_list_is_hardcoded():
    defaults = _defaults()
    assert defaults["log_review_device_parsing"] == {
        "fortigate": {
            "part1.unauthorized_account": "auto",
            "part1.login_failures": "auto",
            "part1.off_hours_login": "auto",
            "part1.off_hours_privilege": "auto",
            "part1.unauthorized_source": "auto",
            "part1.multi_source_login": "auto",
        },
        "switch": {"part1.login_failures": "partial", "part1.off_hours_privilege": "partial"},
    }
    assert defaults["log_review_command_burst"] == {"threshold": 30, "window_minutes": 2}
    assert not [k for k in defaults if "devices" in k], "장비 목록은 인벤토리 그룹에서 읽는다"


@pytest.mark.spec("DEV-005")
def test_no_real_device_numbers_are_in_the_repository_files():
    real = re.compile(r"\bns\d{4}\b")  # 원본의 장비·서버 관리번호 형식
    skipped = {".git", ".venv", "__pycache__", "output"}
    hits = [
        str(p.relative_to(ROOT))
        for p in ROOT.rglob("*")
        if p.is_file()
        and not skipped & set(p.parts)
        and p.suffix in (".yml", ".yaml", ".py", ".md", ".j2", ".json", ".cfg")
        # fake_openbao.py: 설정 문서 스키마가 device를 ns<번호> 형식으로 요구해 가명 ns0001을 쓴다(실제 관리번호 아님).
        # test_openbao_settings.py: load_log_review_targets 테스트에서 fw0001, fw0002 등 가명 사용
        if p.name not in (Path(__file__).name, "fake_openbao.py", "test_openbao_settings.py")
        and real.search(p.read_text(encoding="utf-8", errors="ignore"))
    ]
    assert hits == []
