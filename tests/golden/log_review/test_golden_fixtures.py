"""Golden fixture 검증 (Spec #1 / Ticket #3): 제대로 떴는지, 결정적인지, 가명만 쓰는지.

판정 로직 자체는 시험하지 않는다(그건 엔진을 옮기는 티켓이 이 golden과 대조한다).
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
COMMIT = "68f1421cae0631ec6296b1edfc4d72ada48eff5e"
NAMES = ["findings", "clean", "partial_failures", "unconfigured", "all_failed"]
ORIGIN = os.environ.get("LOG_REVIEW_ORIGIN_REPO", "/home/ppzxc/projects/infra-automation")


def _expected(name):
    return json.loads((HERE / "expected" / ("%s.json" % name)).read_text(encoding="utf-8"))


def _items(name):
    m = _expected(name)["model"]
    return m["part1"] + m["part2"] + m["part3"]


def test_provenance_names_the_original_commit():
    prov = json.loads((HERE / "PROVENANCE.json").read_text(encoding="utf-8"))
    assert prov["source_commit"] == COMMIT
    for n in NAMES:
        assert _expected(n)["captured_from"]["commit"] == COMMIT


@pytest.mark.parametrize("name", NAMES)
def test_every_scenario_has_all_19_9_6_items_with_status_and_table_fields(name):
    m = _expected(name)["model"]
    assert [len(m["part1"]), len(m["part2"]), len(m["part3"])] == [19, 9, 6]
    for item in _items(name):
        assert item["status_label"] and "rows" in item and "columns" in item
        assert (item["final_verdict"], item["remarks"], item["action"]) == ("", "", "")


def test_the_required_cases_are_present():
    labels = [i["status_label"] for n in NAMES for i in _items(n)]
    assert any(l.startswith("조회 실패(") for l in labels)
    assert any("조회 한도" in l for l in labels)  # 한도 도달
    assert any(l.startswith("점검 불가(") for l in labels)
    rows = json.dumps(_expected("unconfigured")["model"]["part1"][0]["rows"], ensure_ascii=False)
    assert "등록된 관리 계정 목록 없음" in rows  # '일부 자동(등록 계정 미선언)'의 원본 동작
    for status in ("auto", "partial", "manual"):
        assert any(i["status"] == status for n in NAMES for i in _expected(n)["model"]["part1"])


def test_intended_deviations_are_marked_with_the_adr():
    for n in NAMES:
        marks = {d["id"]: d for d in _expected(n)["intended_deviations"]}
        assert {"D1", "D2", "D3"} <= set(marks)
        assert all("adr/0001" in d["adr"] for d in marks.values())
    ids = {d["id"] for d in _expected("unconfigured")["intended_deviations"]}
    assert {"D4", "D5"} <= ids


def test_fixtures_use_only_pseudonyms():
    ok_ip = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113|127\.0\.0)\.\d+$")
    for path in HERE.rglob("*.json"):
        for ip in re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", path.read_text(encoding="utf-8")):
            assert ok_ip.match(ip), (path.name, ip)


@pytest.mark.skipif(not Path(ORIGIN).is_dir(), reason="원본 저장소 없음")
def test_recapturing_gives_the_same_golden():
    cmd = [sys.executable, str(ROOT / "scripts" / "capture_golden_log_review.py"), "--check", "--origin", ORIGIN]
    # 커밋 hook이 넘기는 GIT_* 환경을 비운다: 캡처가 다른 저장소(ORIGIN)에 git을 부른다.
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")}
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
