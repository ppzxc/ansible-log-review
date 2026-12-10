"""Forgejo 로그 검토(4부 41~46번) golden 테스트.

실제 OpenObserve 로그를 모방한 데이터로 판정 결과가 기대한 대로 나오는지 검증한다.
"""

from __future__ import annotations

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import forgejo


@pytest.mark.spec("FGJ-009")
def test_forgejo_golden_unauthorized_access():
    """41번: 미등록 사용자 저장소 접근 golden 테스트."""
    ctx = {
        "results": {
            forgejo.FORGEJO_ACCESSES: {
                "ok": True,
                "hits": [
                    {
                        "instance": "git001",
                        "user": "alice",
                        "repo": "team/backend",
                        "minute": "2026-10-15 10:00",
                        "count": 5,
                    },
                    {
                        "instance": "git001",
                        "user": "bob",
                        "repo": "team/backend",
                        "minute": "2026-10-15 11:00",
                        "count": 3,
                    },
                    {
                        "instance": "git001",
                        "user": "charlie",
                        "repo": "team/backend",
                        "minute": "2026-10-15 12:00",
                        "count": 2,
                    },
                    {
                        "instance": "git001",
                        "user": "alice",
                        "repo": "team/frontend",
                        "minute": "2026-10-16 09:00",
                        "count": 7,
                    },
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


@pytest.mark.spec("FGJ-009")
def test_forgejo_golden_permission_change():
    """42번: 저장소 권한 변경 golden 테스트."""
    ctx = {
        "results": {
            forgejo.FORGEJO_PERMISSIONS: {
                "ok": True,
                "hits": [
                    {
                        "instance": "git001",
                        "actor": "admin",
                        "repo": "team/backend",
                        "body": "added write for bob",
                        "minute": "2026-10-15 10:00",
                    },
                    {
                        "instance": "git001",
                        "actor": "admin",
                        "repo": "team/backend",
                        "body": "removed charlie",
                        "minute": "2026-10-20 14:00",
                    },
                ],
            },
            forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
        },
        "settings": {"forgejo": {"instances": ["git001"]}},
        "collection_gap": set(),
        "period": {"days": ["2026-10-01", "2026-10-31"], "month": "2026-10"},
    }
    r = forgejo.judge_permission_change(ctx)
    assert r["status"] == "auto"
    assert r["verdict"] == "확인 필요"
    assert len(r["rows"]) == 2


@pytest.mark.spec("FGJ-009")
def test_forgejo_golden_force_push():
    """44번: 강제 push golden 테스트."""
    ctx = {
        "results": {
            forgejo.FORGEJO_FORCE_PUSHES: {
                "ok": True,
                "hits": [
                    {
                        "instance": "git001",
                        "user": "alice",
                        "repo": "team/backend",
                        "ref_name": "refs/heads/main",
                        "old_commit": "abc123def456",
                        "new_commit": "fed456abc123",
                        "_timestamp": 1729000000000000,
                    },
                ],
            },
            forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
        },
        "settings": {"forgejo": {"instances": ["git001"]}},
        "collection_gap": set(),
        "period": {"days": ["2026-10-01", "2026-10-31"], "month": "2026-10"},
    }
    r = forgejo.judge_force_push(ctx)
    assert r["status"] == "auto"
    assert r["verdict"] == "확인 필요"
    assert r["summary"] == "강제 push 1건(기존 이력 덮어쓰기 위험)"
