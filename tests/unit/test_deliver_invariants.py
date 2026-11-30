"""전달 롤의 정적 불변식: S3 키·SMTP 비밀번호는 환경 변수로만 받고, 그것을 다루는 태스크는 모두 no_log다.

deliver 롤의 네트워크 태스크(S3 uri)가 OpenObserve 주소를 부르지 않는다는 것도 함께 본다.
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

DELIVER = Path(__file__).resolve().parents[2] / "collections/ansible_collections/ppzxc/log_review/roles/deliver"
# 키·비밀번호·주소를 가리키는 표지. 이 문자열이 든 태스크는 no_log여야 한다.
SENSITIVE = (
    "secret_key",
    "access_key",
    "smtp_password",
    "_s3_target",
    "log_review_mail_settings",
    "_log_review_s3.target",
)


def _tasks(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for task in items or []:
        for key in ("block", "rescue", "always"):
            out += _tasks(task.get(key) or [])
        if "block" not in task:
            out.append(task)
    return out


def _all() -> list[tuple[str, dict[str, Any]]]:
    return [
        (f"{path.name}: {t.get('name', '?')}", t)
        for path in sorted(DELIVER.glob("tasks/*.yml"))
        for t in _tasks(yaml.safe_load(path.read_text(encoding="utf-8")) or [])
    ]


@pytest.mark.spec("DLV-007")
def test_every_delivery_task_that_touches_keys_passwords_or_addresses_is_no_log():
    seen = []
    for label, task in _all():
        text = yaml.safe_dump(task).lower()
        if any(mark in text for mark in SENSITIVE):
            seen.append(label)
            assert task.get("no_log") is True, label
    assert len(seen) >= 6  # 표지를 못 찾으면 이 검사가 아무것도 지키지 못한다


@pytest.mark.spec("DLV-007")
def test_keys_and_passwords_come_only_from_environment_variables_and_never_from_defaults_or_the_example_inventory():
    defaults = yaml.safe_load((DELIVER / "defaults/main.yml").read_text(encoding="utf-8"))
    assert not {k for k in defaults if "key" in k or "password" in k}
    assert "log_review_s3" not in defaults and "log_review_mail" not in defaults  # 블록이 있을 때만 켠다
    text = "\n".join(p.read_text(encoding="utf-8") for p in DELIVER.glob("tasks/*.yml"))
    for name in ("LOG_REVIEW_S3_ACCESS_KEY", "LOG_REVIEW_S3_SECRET_KEY", "LOG_REVIEW_SMTP_PASSWORD"):
        assert f"lookup('ansible.builtin.env', '{name}')" in text, name
    inventory = "\n".join(
        p.read_text(encoding="utf-8") for p in (DELIVER.parents[4].parent / "inventory").rglob("*.yml")
    ).lower()
    assert "secret" not in inventory and "password" not in inventory


@pytest.mark.spec("DLV-007")
def test_the_network_tasks_of_the_delivery_role_never_use_the_openobserve_address():
    uri = [t for _, t in _all() if "ansible.builtin.uri" in t]
    assert uri
    for task in uri:
        assert "openobserve" not in yaml.safe_dump(task).lower()
        assert task.get("no_log") is True and task["ansible.builtin.uri"]["method"] in ("GET", "PUT")
