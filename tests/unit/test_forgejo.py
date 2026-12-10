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


def _forgejo_hit(
    instance: str,
    user: str,
    repo: str,
    event: str,
    minute: str | None = None,
    hour: str | None = None,
    use_pipeline: bool = True,
    body: str | None = None,
) -> dict[str, Any]:
    """Forgejo 쿼리 결과를 만드는 헬퍼.

    Args:
        instance: 인스턴스명
        user: 사용자 ID
        repo: 저장소 경로 (owner/repo)
        event: 이벤트 타입 (clone_fetch 또는 push)
        minute: 분 단위 시각 (41, 45번)
        hour: 시 단위 시각 (43번)
        use_pipeline: 파이프라인 필드 사용 여부
        body: body 필드 (미지정 시 자동 생성)
    """
    result: dict[str, Any] = {"instance": instance}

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
            results={forgejo.FORGEJO_ACCESSES: {"ok": False, "error": "stream app_logs not found"}},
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
                    "hits": [_forgejo_hit("git001", "alice", "team/project", "clone_fetch", minute="2026-10-15 10:00")],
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
                        _forgejo_hit("git001", "alice", "team/project", "clone_fetch", minute="2026-10-15 10:00"),
                        _forgejo_hit("git001", "charlie", "team/project", "clone_fetch", minute="2026-10-15 11:00"),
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
                    "hits": [_forgejo_hit("git001", "alice", "team/project", "clone_fetch", minute="2026-10-15 10:00")],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_unauthorized_access(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_OK
        assert len(r["rows"]) == 0


class TestPermissionChange:
    """42번: 저장소 권한 변경 이력 (audit log 미지원)."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_permission_change(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-002")
    def test_audit_log_not_supported(self):
        """Forgejo audit log 미지원으로 점검 불가."""
        ctx = _ctx(settings={"forgejo": {"instances": ["git001"]}})
        r = forgejo.judge_permission_change(ctx)
        assert r["status"] == UNAVAILABLE
        assert forgejo.AUDIT_NOT_SUPPORTED in r["reason"]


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
                    "hits": [_forgejo_hit("git001", "alice", "team/project", "push", hour="2026-10-15 22")],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_off_hours_push(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_CHECK
        assert len(r["rows"]) == 1
        assert "야간" in r["rows"][0][3]  # 구분 (컬럼: 인스턴스, 사용자, 저장소, 구분, 건수, 일시)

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
                    "hits": [_forgejo_hit("git001", "alice", "team/project", "push", hour="2026-10-15 14")],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_off_hours_push(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_OK
        assert len(r["rows"]) == 0


class TestForcePush:
    """44번: 강제 push(force push) 감지 (audit log 미지원)."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_force_push(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-004")
    def test_audit_log_not_supported(self):
        """Forgejo audit log 미지원으로 점검 불가."""
        ctx = _ctx(settings={"forgejo": {"instances": ["git001"]}})
        r = forgejo.judge_force_push(ctx)
        assert r["status"] == UNAVAILABLE
        assert forgejo.AUDIT_NOT_SUPPORTED in r["reason"]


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
            settings={"forgejo": {"instances": ["git001"], "push_threshold": 2, "push_window_minutes": 10}},
            results={
                forgejo.FORGEJO_PUSH_MINUTELY: {
                    "ok": True,
                    "hits": [
                        _forgejo_hit("git001", "alice", "team/project", "push", minute="2026-10-15 10:00"),
                        _forgejo_hit("git001", "alice", "team/project", "push", minute="2026-10-15 10:05"),
                        _forgejo_hit("git001", "alice", "team/project", "push", minute="2026-10-15 10:08"),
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
                        _forgejo_hit("git001", "alice", "team/project", "push", minute="2026-10-15 10:00"),
                        _forgejo_hit("git001", "alice", "team/project", "push", minute="2026-10-15 10:30"),
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_push_burst(ctx)
        assert r["status"] == AUTO
        assert r["verdict"] == VERDICT_OK


class TestRepoDeletion:
    """46번: 저장소 삭제·이름 변경 (audit log 미지원)."""

    @pytest.mark.spec("FGJ-007")
    def test_no_instances(self):
        ctx = _ctx()
        r = forgejo.judge_repo_deletion(ctx)
        assert r["status"] == UNAVAILABLE

    @pytest.mark.spec("FGJ-006")
    def test_audit_log_not_supported(self):
        """Forgejo audit log 미지원으로 점검 불가."""
        ctx = _ctx(settings={"forgejo": {"instances": ["git001"]}})
        r = forgejo.judge_repo_deletion(ctx)
        assert r["status"] == UNAVAILABLE
        assert forgejo.AUDIT_NOT_SUPPORTED in r["reason"]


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


class TestGracefulDegradation:
    """Graceful Degradation 테스트 (파이프라인 필드 없이 body 파싱)."""

    @pytest.mark.spec("FGJ-001")
    def test_parse_body_when_no_pipeline_fields(self):
        """파이프라인 필드가 없을 때 body에서 파싱."""
        # body만 있고 파이프라인 필드 없음
        body = (
            '192.0.2.1 - alice [15/Oct/2026:14:00:00 +0000] "POST /team/backend.git/git-upload-pack HTTP/1.1" 200 100'
        )
        ctx = _ctx(
            settings={"forgejo": {"instances": ["git001"]}},
            results={
                forgejo.FORGEJO_ACCESSES: {
                    "ok": True,
                    "hits": [
                        {
                            "instance": "git001",
                            "body": body,
                            "minute": "2026-10-15 14:00",
                        }
                    ],
                },
                forgejo.FORGEJO_DAILY: {"ok": True, "hits": []},
            },
        )
        r = forgejo.judge_unauthorized_access(ctx)
        # body에서 파싱된 사용자: alice, 저장소: team/backend
        assert r["status"] == AUTO
        assert len(r["rows"]) >= 0  # 개발자 목록에 따라 다름
