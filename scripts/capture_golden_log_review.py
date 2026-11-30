#!/usr/bin/env python3
"""원본 infra-automation 68f1421의 Log Review 판정 결과를 golden 특성화 fixture로 뜬다 (Spec #1 / Ticket #3).

    python3 scripts/capture_golden_log_review.py [--origin REPO] [--check]

원본 저장소는 읽기만 한다: ``git archive 68f1421 filter_plugins``를 임시 폴더에 풀어 그 필터를 import한다(워크트리·브랜치를 만들지
않는다). 입력은 ``tests/golden/log_review/scenarios.py``, 출력은 ``tests/golden/log_review/{inputs,expected}/<시나리오>.json``과
``PROVENANCE.json``이다. 시각·실행 ID는 입력에서 주입하므로 다시 돌려도 같은 파일이 나온다. ``--check``는 쓰지 않고 달라졌으면 1로 끝난다.
"""
import argparse
import copy
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden" / "log_review"
ORIGIN_COMMIT = "68f1421cae0631ec6296b1edfc4d72ada48eff5e"
DEFAULT_ORIGIN = "/home/ppzxc/projects/infra-automation"
ADR = "docs/adr/0001 (Host Audit에서 분리, 의도된 이탈; 저장소 뼈대 티켓 #2가 작성)"
NOTE_NO_LIST = "등록된 관리 계정 목록 없음(점검 대상 밖이거나 계정 정보를 얻지 못함)"

# 의도된 이탈 5개(Spec #1). golden은 원본 동작 그대로이고, 닿는 위치는 시나리오마다 intended_deviations로 표시한다.
DEVIATIONS = {
    "D1": {"topic": "첫 장 서명란, 마지막 쪽 결재란 없음",
           "golden": "model.approvals(마지막 쪽 결재란 3칸)가 있고 첫 장에 서명란이 없다",
           "new_expected": "approvals 없음. 첫 장 서명란 3칸(log_review_signoff_roles 기본값 점검자·정보보호관리자·정보보호책임자(CISO)), 성명·서명·일자 빈 칸"},
    "D2": {"topic": "별도 메일", "golden": "보고서 파일명 host-audit-<run_id>-log-review.html, Host Audit 메일의 세 번째 첨부",
           "new_expected": "Log Review 전용 메일 한 통에 보고서 한 부 첨부. 파일명은 보관·메일 티켓(#7)이 정함"},
    "D3": {"topic": "실행 ID 접두어", "golden": "run_id ha-<UTC 시작 시각>", "new_expected": "run_id lr-<UTC 시작 시각>"},
    "D4": {"topic": "계정·주소 입력 출처",
           "golden": "등록 계정은 접속 해석 결과·Asset Inventory, 관리 호스트 주소는 호스트 기록에서 온다. 계정을 모르는 호스트의 1번 행은 '등록된 관리 계정 목록 없음' 비고 + 자동 점검(확인 필요)",
           "new_expected": "인벤토리·OpenBao 선언 문서·기준 목록 문서에서 읽는다. 등록 계정을 모르는 호스트의 1번은 일부 자동(등록 계정 미선언)"},
    "D5": {"topic": "전환기 전월 서명본", "golden": "직전 정기 실행이 없으면 3부 6번 점검 불가(전월 정기 실행 없음)",
           "new_expected": "log_review_legacy_signed가 있으면 기존 Host Audit 보관소의 직전 서명본 기록을 읽고, 없으면 '기준 없음(첫 정기 실행)'. 어느 쪽도 '없음'으로 적지 않는다"},
}


def _mark(dev_id, paths):
    return dict(DEVIATIONS[dev_id], id=dev_id, paths=paths, adr=ADR)


def load_original(origin):
    """68f1421의 filter_plugins를 임시 폴더에 풀어 import 경로에 올린다. 원본 저장소는 읽기만 한다."""
    head = subprocess.run(["git", "-C", origin, "rev-parse", ORIGIN_COMMIT[:7]], capture_output=True, text=True, check=True)
    if head.stdout.strip() != ORIGIN_COMMIT:
        raise SystemExit("원본 커밋이 %s가 아님: %s" % (ORIGIN_COMMIT, head.stdout.strip()))
    tmp = tempfile.mkdtemp(prefix="log-review-orig-")
    archive = subprocess.run(["git", "-C", origin, "archive", ORIGIN_COMMIT, "filter_plugins"], capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", tmp], input=archive.stdout, check=True)
    sys.path.insert(0, os.path.join(tmp, "filter_plugins"))
    import host_audit_log_review as model_mod
    import host_audit_log_review_accounts as accounts
    import host_audit_log_review_signed as signed
    import host_audit_log_review_sources as sources
    return model_mod, accounts, signed, sources


def _expand(scenario, queries):
    sizes = {q["name"]: q["size"] for q in queries}
    uri = []
    for name, resp in scenario["responses"].items():
        resp = copy.deepcopy(resp)
        body = resp.get("json")
        if isinstance(body, dict) and "hits_repeat" in body:
            rep = body.pop("hits_repeat")
            times = sizes[name] if rep["times"] == "size" else int(rep["times"])
            body["hits"] = [dict(rep["row"]) for _ in range(times)]
        resp["item"] = {"name": name, "size": sizes[name]}
        uri.append(resp)
    return uri


def capture(scenario, mods):
    model_mod, accounts, signed, sources = mods
    meta = copy.deepcopy(scenario["meta"])
    settings = copy.deepcopy(scenario["settings"])
    period = model_mod.host_audit_log_review_period(meta["started_at"], meta["timezone"])
    queries = model_mod.host_audit_log_review_queries(period)
    results = model_mod.host_audit_log_review_results(_expand(scenario, queries), scenario["problem"])
    account_hosts = accounts.host_audit_log_review_account_hosts(scenario["account_sources"], scenario["asset_inventory_hosts"])
    managed = sources.host_audit_log_review_managed_addresses(scenario["host_records"], scenario["declared_addresses"])
    settings.setdefault("accounts", {})["hosts"] = account_hosts
    if isinstance(settings.get("sources"), dict):
        settings["sources"]["managed_addresses"] = managed
    prev = scenario["previous_signed"]
    previous = signed.host_audit_log_review_signed_lookup(
        prev["history"], {"run_id": meta["run_id"], "started_at": meta["started_at"]}, prev["response"], meta["timezone"])
    settings["previous_signed_copy"] = previous
    meta.update(period=period, settings=settings)
    model = model_mod.host_audit_log_review_model(results, meta)
    marks = [_mark("D1", ["model.approvals"]), _mark("D2", ["file_name"]), _mark("D3", ["model.run_id"])]
    if any(NOTE_NO_LIST in str(row) for row in model["part1"][0]["rows"]):
        marks.append(_mark("D4", ["accounts_hosts", "model.part1[0]"]))
    if previous.get("state") == "no_previous":
        marks.append(_mark("D5", ["previous_signed_copy", "model.part3[5]"]))
    counts = {s["label"]: s["count"] for s in model["counts"]}
    return {
        "scenario": scenario["name"], "description": scenario["description"],
        "captured_from": {"repo": "infra-automation", "commit": ORIGIN_COMMIT},
        "queries": [{"name": q["name"], "size": q["size"]} for q in queries],
        "results": {n: {"ok": r["ok"], "error": r["error"], "hits": len(r["hits"])} for n, r in sorted(results.items())},
        "accounts_hosts": account_hosts, "managed_addresses": managed, "previous_signed_copy": previous,
        "file_name": model_mod.host_audit_log_review_file_name(meta["run_id"]),
        "status_counts": counts, "model": model, "intended_deviations": marks,
    }


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--origin", default=os.environ.get("LOG_REVIEW_ORIGIN_REPO", DEFAULT_ORIGIN))
    ap.add_argument("--check", action="store_true", help="쓰지 않고 현재 fixture와 같은지만 본다")
    args = ap.parse_args()
    mods = load_original(args.origin)
    sys.path.insert(0, str(GOLDEN))
    from scenarios import SCENARIOS
    files = {"PROVENANCE.json": dump({
        "source_repo": "infra-automation", "source_commit": ORIGIN_COMMIT, "source_ref": "origin/main (#663)",
        "captured_by": "scripts/capture_golden_log_review.py", "scenarios": [s["name"] for s in SCENARIOS],
        "html_rendered": False, "note": "판정 모델·조회 정의·결과 정규화·서명본 조회·허용 계정·관리 주소 필터를 떴다. HTML 렌더와 메일 요약은 해당 티켓이 만든다."})}
    for s in SCENARIOS:
        files["inputs/%s.json" % s["name"]] = dump(s)
        files["expected/%s.json" % s["name"]] = dump(capture(s, mods))
    stale = []
    for rel, text in sorted(files.items()):
        path = GOLDEN / rel
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(rel)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    if stale:
        print("달라진 fixture:", ", ".join(stale))
        return 1
    print("%d개 파일 %s" % (len(files), "일치" if args.check else "기록"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
