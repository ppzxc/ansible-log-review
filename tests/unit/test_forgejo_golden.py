"""Forgejo 로그 검토(4부 41, 43, 45번) golden 테스트.

실제 OpenObserve 로그를 모방한 데이터로 판정 결과가 기대한 대로 나오는지 검증한다.
42, 44, 46번은 Forgejo audit log 미지원으로 점검 불가다.
"""

from __future__ import annotations

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import forgejo


def _forgejo_hit(
    instance: str,
    user: str,
    repo: str,
    event: str,
    minute: str | None = None,
    hour: str | None = None,
    use_pipeline: bool = True,
    body: str | None = None,
) -> dict:
    """Forgejo 쿼리 결과를 만드는 헬퍼."""
    result: dict = {"instance": instance}

    # 파이프라인 필드 추가
    if use_pipeline:
        result["forgejo_user"] = user
        result["forgejo_repo"] = repo
        result["forgejo_event"] = event

    # body 필드 생성 (파이프라인 미적용 시 사용)
    if body is None:
        git_path = f"/{repo}.git/git-{event.replace('_', '-')}-pack"
        body = f'192.0.2.1 - {user} [15/Oct/2026:10:00:00 +0000] "POST {git_path} HTTP/1.1" 200 100'
    result["body"] = body

    if minute:
        result["minute"] = minute
    if hour:
        result["hour"] = hour

    return result


@pytest.mark.spec("FGJ-009")
def test_forgejo_golden_unauthorized_access():
    """41번: 미등록 사용자 저장소 접근 golden 테스트."""
    ctx = {
        "results": {
            forgejo.FORGEJO_ACCESSES: {
                "ok": True,
                "hits": [
                    _forgejo_hit("git001", "alice", "team/backend", "clone_fetch", minute="2026-10-15 10:00"),
                    _forgejo_hit("git001", "bob", "team/backend", "clone_fetch", minute="2026-10-15 11:00"),
                    _forgejo_hit("git001", "charlie", "team/backend", "clone_fetch", minute="2026-10-15 12:00"),
                    _forgejo_hit("git001", "alice", "team/frontend", "clone_fetch", minute="2026-10-16 09:00"),
                ],
            },
            forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
        },
        "settings": {
            "forgejo": {
                "instances": ["git001"],
                "developers": [
                    {"repo": "team/backend", "users": ["alice", "bob"]},
                    {"repo": "team/frontend", "users": ["alice", "david"]},
                ],
            }
        },
        "collection_gap": set(),
        "period": {"days": ["2026-10-01", "2026-10-31"], "month": "2026-10"},
    }
    r = forgejo.judge_unauthorized_access(ctx)
    assert r["status"] == "auto"
    assert r["verdict"] == "확인 필요"
    # charlie는 team/backend에 등록되지 않음
    assert any("charlie" in str(row) for row in r["rows"])


@pytest.mark.spec("FGJ-002")
def test_forgejo_golden_permission_change_unavailable():
    """42번: 저장소 권한 변경 - audit log 미지원으로 점검 불가."""
    ctx = {
        "settings": {"forgejo": {"instances": ["git001"]}},
        "collection_gap": set(),
        "period": {"days": ["2026-10-01", "2026-10-31"], "month": "2026-10"},
        "results": {},
    }
    r = forgejo.judge_permission_change(ctx)
    assert r["status"] == "unavailable"
    assert forgejo.AUDIT_NOT_SUPPORTED in r["reason"]


@pytest.mark.spec("FGJ-004")
def test_forgejo_golden_force_push_unavailable():
    """44번: 강제 push - audit log 미지원으로 점검 불가."""
    ctx = {
        "settings": {"forgejo": {"instances": ["git001"]}},
        "collection_gap": set(),
        "period": {"days": ["2026-10-01", "2026-10-31"], "month": "2026-10"},
        "results": {},
    }
    r = forgejo.judge_force_push(ctx)
    assert r["status"] == "unavailable"
    assert forgejo.AUDIT_NOT_SUPPORTED in r["reason"]
