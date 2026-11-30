"""정적 불변식: OpenObserve는 POST _search뿐이고, 자격증명·조회 결과를 다루는 태스크는 모두 no_log다.

롤의 태스크 YAML을 읽어 검사한다(ansible-playbook 없이). 원본 tests/test_host_audit_log_review_tasks.py의 같은 불변식을 옮겼다.
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

COLLECTION = Path(__file__).resolve().parents[2] / "collections/ansible_collections/ppzxc/log_review"
# 자격증명·조회 결과·모델(계정명·출발지 포함)을 가리키는 표지. 이 문자열이 든 태스크는 no_log여야 한다.
SENSITIVE = ("password", "username", "log_review_search", "log_review_model", "log_review_results", "_results")
# 네트워크로 나가는 모듈
NETWORK_MODULES = ("ansible.builtin.uri", "ansible.builtin.get_url", "ansible.builtin.command", "ansible.builtin.shell")


def _tasks(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for task in items or []:
        for key in ("block", "rescue", "always"):
            out += _tasks(task.get(key) or [])
        if not any(k in task for k in ("block",)):
            out.append(task)
    return out


def _all_tasks() -> list[tuple[str, dict[str, Any]]]:
    found = []
    for path in sorted(COLLECTION.glob("roles/*/tasks/*.yml")):
        for task in _tasks(yaml.safe_load(path.read_text(encoding="utf-8")) or []):
            found.append((f"{path.parent.parent.name}/{path.name}: {task.get('name', '?')}", task))
    return found


@pytest.mark.spec("SRC-002")
def test_the_only_task_that_talks_to_openobserve_is_a_post_to_search():
    # OpenObserve를 부르는 쪽은 search 롤이다. deliver 롤의 S3·재발송 uri는 test_deliver_invariants.py가 지킨다.
    network = [
        (label, t) for label, t in _all_tasks() if label.startswith("search/") and any(m in t for m in NETWORK_MODULES)
    ]
    assert len(network) == 1, [label for label, _ in network]
    label, task = network[0]
    uri = task["ansible.builtin.uri"]
    assert uri["method"] == "POST", label
    assert uri["url"].count("/api/") == 1 and uri["url"].endswith("/_search")


@pytest.mark.spec("SRC-002")
def test_no_task_or_plugin_calls_openobserve_by_any_other_path():
    for path in COLLECTION.rglob("*"):
        # OpenBao 읽기 지점(openbao*.py)은 OpenObserve가 아니라 OpenBao만 부른다(docs/spec/openbao.md).
        if path.is_file() and path.suffix in (".py", ".yml", ".j2") and "plugins" in path.parts:
            if path.name.startswith("openbao"):
                continue
            body = path.read_text(encoding="utf-8").lower()
            assert "requests." not in body and "urllib.request" not in body and "http.client" not in body, path.name


@pytest.mark.spec("RPT-005")
def test_every_task_that_handles_credentials_or_search_results_is_no_log():
    sensitive = []
    for label, task in _all_tasks():
        text = yaml.safe_dump(task).lower()
        if any(mark in text for mark in SENSITIVE):
            sensitive.append(label)
            assert task.get("no_log") is True, label
    assert sensitive  # 표지를 못 찾으면 이 검사가 아무것도 지키지 못한다


@pytest.mark.spec("RPT-005")
def test_the_search_task_takes_failures_as_values_and_never_marks_itself_changed():
    task = next(t for label, t in _all_tasks() if label.startswith("search/") and "ansible.builtin.uri" in t)
    assert task["failed_when"] is False and task["changed_when"] is False and task["no_log"] is True


@pytest.mark.spec("RPT-005")
def test_credentials_come_only_from_environment_variables():
    for path in (COLLECTION / "roles").rglob("defaults/main.yml"):
        defaults = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name in ("log_review_openobserve_username", "log_review_openobserve_password"):
            if name in defaults:
                assert "ansible.builtin.env" in defaults[name], name
    example = "\n".join(
        p.read_text(encoding="utf-8") for p in (COLLECTION.parents[3] / "inventory").rglob("*.yml")
    ).lower()
    assert "password" not in example
