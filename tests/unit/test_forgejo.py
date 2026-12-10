"""Forgejo 로그 검토(4부 41~46번) 단위 테스트."""

from __future__ import annotations

from typing import Any

import pytest
from ansible_collections.ppzxc.log_review.plugins.module_utils import forgejo
from ansible_collections.ppzxc.log_review.plugins.module_utils.items import (
    AUTO,
    PARTIAL,
    UNAVAILABLE,
    VERDICT_CHECK,
    VERDICT_OK,
)


def _ctx(results: dict | None = None, settings: dict | None = None, gap: set | None = None) -> dict:
    return {
        "results": results or {},
        "settings": settings or {},
        "collection_gap": gap or set(),
        "period": {"days": ["2026-10-01", "2026-10-02"], "month": "2026-10"},
    }


def _hit(**kwargs: Any) -> dict[str, Any]:
    return kwargs


class TestUnauthorizedAccess:
    """41번: 미등록 사용자 저장소 접근."""

    @pytest.mark.spec("FGJ-001")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_unauthorized_access(ctx)
        assert r["status"] == UNAVAILABLE
        assert forgejo.NOT_CONFIGURED in r["reason"]

    @pytest.mark.spec("FGJ-008")
    def test_no_stream(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={forgejo.FORGEJO_ACCESSES: {"ok": False, "error": "stream forgejo_logs not found"}},
        )
        r = forgejo.judge_unauthorized_access(ctx)
        assert r["status"] == UNAVAILABLE
        assert forgejo.NO_STREAM in r["reason"]

    @pytest.mark.spec("FGJ-001")
    def test_no_developers_list(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={
                forgejo.FORGEJO_ACCESSES: {
                    "ok": True,
                    "hits": [
                        _hit(instance="git001", user="alice", repo="team/project", minute="2026-10-15 10:00", count=5)
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_unauthorized_access(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert forgejo.NO_DEVELOPERS in r["summary"]
        assert len(r["rows"]) == 1

    @pytest.mark.spec("FGJ-001")
    def test_authorized_user_not_listed(self):
        ctx = _ctx(
            settings={
                "forgejo": {
                    "instances": ["git001"],
                    "developers": [{"repo": "team/project", "users": ["alice", "bob"]}],
                }
            },
            results={
                forgejo.FORGEJO_ACCESSES: {
                    "ok": True,
                    "hits": [
                        _hit(instance="git001", user="alice", repo="team/project", minute="2026-10-15 10:00", count=5),
                        _hit(
                            instance="git001", user="charlie", repo="team/project", minute="2026-10-15 11:00", count=3
                        ),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_unauthorized_access(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1
        assert r["rows"][0][2] == "charlie"  # 사용자

    @pytest.mark.spec("FGJ-001")
    def test_all_authorized(self):
        ctx = _ctx(
            settings={
                "forgejo": {
                    "instances": ["git001"],
                    "developers": [{"repo": "team/project", "users": ["alice", "bob"]}],
                }
            },
            results={
                forgejo.FORGEJO_ACCESSES: {
                    "ok": True,
                    "hits": [
                        _hit(instance="git001", user="alice", repo="team/project", minute="2026-10-15 10:00", count=5),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_unauthorized_access(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_OK
        assert len(r["rows"]) == 0


class TestPermissionChange:
    """42번: 저장소 권한 변경 이력."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_permission_change(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-002")
    def test_permission_changes(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={
                forgejo.FORGEJO_PERMISSIONS: {
                    "ok": True,
                    "hits": [
                        _hit(
                            instance="git001",
                            actor="admin",
                            repo="team/project",
                            body="added write permission for bob",
                            minute="2026-10-15 10:00",
                        ),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_permission_change(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1


class TestOffHoursPush:
    """43번: 업무시간 외 소스코드 push/merge."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_off_hours_push(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-003")
    def test_off_hours_push(self):
        ctx = _ctx(
            settings={
                "forgejo": {"instances": ["git001"]},
                "accounts": {
                    "business_hours": {"start": 8, "end": 20},
                    "holidays": {"2026": ["2026-10-05"]},
                },
            },
            results={
                forgejo.FORGEJO_PUSHES: {
                    "ok": True,
                    "hits": [
                        _hit(
                            instance="git001",
                            user="alice",
                            repo="team/project",
                            branch="main",
                            hour="2026-10-15 22",
                            count=3,
                        ),  # 야간
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_off_hours_push(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1
        assert "야간" in r["rows"][0][4]  # 구분

    @pytest.mark.spec("FGJ-003")
    def test_business_hours_push(self):
        ctx = _ctx(
            settings={
                "forgejo": {"instances": ["git001"]},
                "accounts": {
                    "business_hours": {"start": 8, "end": 20},
                    "holidays": {"2026": ["2026-10-05"]},
                },
            },
            results={
                forgejo.FORGEJO_PUSHES: {
                    "ok": True,
                    "hits": [
                        _hit(
                            instance="git001",
                            user="alice",
                            repo="team/project",
                            branch="main",
                            hour="2026-10-15 14",
                            count=3,
                        ),  # 업무시간
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_off_hours_push(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_OK
        assert len(r["rows"]) == 0


class TestForcePush:
    """44번: 강제 push(force push) 감지."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_force_push(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-004")
    def test_force_pushes(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={
                forgejo.FORGEJO_FORCE_PUSHES: {
                    "ok": True,
                    "hits": [
                        _hit(
                            instance="git001",
                            user="alice",
                            repo="team/project",
                            ref_name="refs/heads/main",
                            old_commit="abc123def456",
                            new_commit="fed456abc123",
                            _timestamp=1698761234567890,
                        ),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_force_push(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1


class TestPushBurst:
    """45번: 짧은 시간 과도한 push."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_push_burst(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-005")
    def test_push_burst_exceeded(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"], "push_threshold": 5, "push_window_minutes": 10}},
            results={
                forgejo.FORGEJO_PUSH_MINUTELY: {
                    "ok": True,
                    "hits": [
                        _hit(instance="git001", user="alice", minute="2026-10-15 10:00", pushes=3),
                        _hit(instance="git001", user="alice", minute="2026-10-15 10:05", pushes=4),
                        _hit(instance="git001", user="alice", minute="2026-10-15 10:08", pushes=2),  # 10분 내 9회
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_push_burst(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1

    @pytest.mark.spec("FGJ-005")
    def test_push_normal(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"], "push_threshold": 10, "push_window_minutes": 10}},
            results={
                forgejo.FORGEJO_PUSH_MINUTELY: {
                    "ok": True,
                    "hits": [
                        _hit(instance="git001", user="alice", minute="2026-10-15 10:00", pushes=2),
                        _hit(instance="git001", user="alice", minute="2026-10-15 10:30", pushes=3),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_push_burst(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_OK


class TestRepoDeletion:
    """46번: 저장소 삭제·이름 변경."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_repo_deletion(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-006")
    def test_repo_deletion(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={
                forgejo.FORGEJO_REPO_CHANGES: {
                    "ok": True,
                    "hits": [
                        _hit(
                            instance="git001",
                            actor="admin",
                            repo="old-project",
                            event_name="repo.delete",
                            _timestamp=1698761234567890,
                        ),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_repo_deletion(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1
        assert "삭제" in r["rows"][0][3]

    @pytest.mark.spec("FGJ-006")
    def test_repo_rename(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={
                forgejo.FORGEJO_REPO_CHANGES: {
                    "ok": True,
                    "hits": [
                        _hit(
                            instance="git001",
                            actor="admin",
                            repo="old-name",
                            event_name="repo.rename",
                            _timestamp=1698761234567890,
                        ),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_repo_deletion(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1
        assert "이름 변경" in r["rows"][0][3]


class TestCollectionGap:
    """수집 공백 Forgejo 인스턴스."""

    @pytest.mark.spec("FGJ-010")
    def test_gap_makes_partial(self):
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={
                forgejo.FORGEJO_ACCESSES: {"ok": True, "hits": []},
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
            gap={"git001"},
        )
        r = forgejo.judge_unauthorized_access(ctx)
        assert r["status"] == PARTIAL
        assert r["verdict"] == VERDICT_CHECK
        assert "git001" in r["summary"]
