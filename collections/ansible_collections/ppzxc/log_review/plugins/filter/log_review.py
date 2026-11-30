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
from ansible_collections.ppzxc.log_review.plugins.module_utils import s3, signed, summary
from ansible_collections.ppzxc.log_review.plugins.module_utils.accounts import account_hosts
from ansible_collections.ppzxc.log_review.plugins.module_utils.deferred import defer_failure, deferred_failure_message
from ansible_collections.ppzxc.log_review.plugins.module_utils.mail import mail_outcome, resolve_mail_settings
from ansible_collections.ppzxc.log_review.plugins.module_utils.model import build_model
from ansible_collections.ppzxc.log_review.plugins.module_utils.period import review_period, run_id
from ansible_collections.ppzxc.log_review.plugins.module_utils.queries import build_queries
from ansible_collections.ppzxc.log_review.plugins.module_utils.results import normalize_results
from ansible_collections.ppzxc.log_review.plugins.module_utils.retention import expired_runs
from ansible_collections.ppzxc.log_review.plugins.module_utils.sources import managed_addresses


def s3_target(block: Any, access_key: str, secret_key: str) -> Any:
    return s3.resolve_target(block, access_key, secret_key)


def s3_request(target: Any, method: str, key: str, query: Any, payload_sha256: Any, signed_at: str) -> Any:
    return s3.s3_request(target, method, key, query, payload_sha256, signed_at=signed_at)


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
            "log_review_summary": _wrap(summary.run_summary),
            "log_review_mail_document": _wrap(summary.mail_document),
            "log_review_report_matches": _wrap(summary.report_matches),
            "log_review_mail_settings": _wrap(resolve_mail_settings),
            "log_review_mail_outcome": _wrap(mail_outcome),
            "log_review_defer_failure": _wrap(defer_failure),
            "log_review_deferred_message": _wrap(deferred_failure_message),
            "log_review_expired_runs": _wrap(expired_runs),
            "log_review_s3_target": _wrap(s3_target),
            "log_review_s3_request": _wrap(s3_request),
            "log_review_s3_prefix": _wrap(s3.storage_prefix),
            "log_review_s3_prefix_of": _wrap(s3.prefix_for_run_id),
            "log_review_s3_plan": _wrap(s3.upload_plan),
            "log_review_s3_outcome": _wrap(s3.upload_outcome),
            "log_review_s3_failure": _wrap(s3.storage_failure),
            "log_review_s3_pointer": _wrap(s3.pointer_document),
            "log_review_s3_pointer_key": _wrap(s3.pointer_key),
            "log_review_account_hosts": _wrap(account_hosts),
            "log_review_signed_pointer_keys": _wrap(signed.pointer_keys),
            "log_review_signed_pointer_history": _wrap(signed.pointer_history),
            "log_review_signed_pick": _wrap(signed.previous_pick),
            "log_review_signed_keys": _wrap(signed.keys),
            "log_review_signed_lookup": _wrap(signed.previous_lookup),
            "log_review_signed_request": _wrap(signed.register_request),
            "log_review_signed_file_problems": _wrap(signed.file_problems),
            "log_review_signed_target": _wrap(signed.register_target),
            "log_review_signed_record": _wrap(signed.register_record),
            "log_review_signed_already_kept": _wrap(signed.already_kept),
        }
