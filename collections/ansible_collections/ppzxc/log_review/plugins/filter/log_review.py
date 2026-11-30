"""Log Review 필터: 순수 Python 엔진(module_utils)의 얇은 어댑터. 판정은 모두 엔진에 있다."""

from __future__ import annotations

DOCUMENTATION = """
  name: log_review
  author: ppzxc
  short_description: Log Review Report engine adapters
  description:
    - Thin Ansible adapters over the pure-Python engine in plugins/module_utils.
    - Filters are log_review_run_id, log_review_period, log_review_queries, log_review_results, log_review_managed_addresses and log_review_model.
"""

from typing import Any

from ansible.errors import AnsibleFilterError
from ansible_collections.ppzxc.log_review.plugins.module_utils.accounts import account_hosts
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period, run_id
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results
from ansible_collections.ppzxc.log_review.plugins.module_utils.sources import managed_addresses


def _wrap(fn: Any) -> Any:
    def adapter(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except ValueError as exc:
            raise AnsibleFilterError(f"{fn.__name__}: {exc}") from exc

    adapter.__name__ = fn.__name__
    return adapter


class FilterModule:
    def filters(self) -> dict[str, Any]:
        return {
            "log_review_run_id": _wrap(run_id),
            "log_review_period": _wrap(review_period),
            "log_review_queries": _wrap(build_queries),
            "log_review_results": _wrap(normalize_results),
            "log_review_managed_addresses": _wrap(managed_addresses),
            "log_review_model": _wrap(build_model),
            "log_review_account_hosts": _wrap(account_hosts),
        }
