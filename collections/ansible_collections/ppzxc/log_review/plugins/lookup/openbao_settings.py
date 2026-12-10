"""OpenBao 설정 읽기 lookup: 규칙은 plugins/module_utils/openbao_settings.py에 있다(이 파일은 얇은 어댑터)."""

from __future__ import annotations

DOCUMENTATION = r"""
name: openbao_settings
author: ppzxc
short_description: Read the Log Review settings from OpenBao (read-only)
description:
  - Returns a map with C(openobserve) (url, org, ca_file, username, password), C(reference) (the C(inventory/config/log_review)
    document, schema-checked), C(mail_recipients) and C(asset_addresses) (Endpoint addresses of the C(hosts) assets, read only).
  - Also returns C(collection_targets) (Log Review targets, auto-read from OpenBao KV if no hosts param).
  - The result holds credentials, so the calling task must be C(no_log). AppRole values come only from the environment
    variables C(VAULT_ROLE_ID) and C(VAULT_SECRET_ID). See docs/spec/openbao.md.
options:
  config:
    description: The C(log_review_openbao) inventory block (no secrets).
    type: dict
    required: true
  hosts:
    description:
      - Target host names. Their C(inventory/assets/<name>/endpoints) documents are read for addresses (C(asset_addresses)).
      - If not provided, C(collection_targets) will be read from OpenBao KV.
    type: list
    elements: str
    default: []
"""

from typing import Any

from ansible.errors import AnsibleLookupError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display
from ansible_collections.ppzxc.log_review.plugins.module_utils.openbao import OpenBaoError, Reader
from ansible_collections.ppzxc.log_review.plugins.module_utils.openbao_settings import (
    load_account_names,
    load_log_review_targets,
    load_settings,
)

display = Display()


class LookupModule(LookupBase):  # type: ignore[misc]
    def run(self, terms: list[Any], variables: dict[str, Any] | None = None, **kwargs: Any) -> list[Any]:
        try:
            reader = Reader(kwargs.get("config"))
            inventory_hosts = [str(h) for h in kwargs.get("hosts") or []]

            # 공통: 설정 읽기 (OpenObserve credentials, reference, mail_recipients 등)
            base_settings = load_settings(reader, inventory_hosts)

            # ENV > OpenBao > Inventory 순서
            # OpenBao KV에서 대상 읽기 시도 (log_review.enabled=true)
            collection_targets = load_log_review_targets(reader)

            if collection_targets.get("hosts") or collection_targets.get("devices"):
                # OpenBao KV에 log_review 설정 있음 → 이 hosts로 account_names 읽기
                account_hosts = collection_targets.get("hosts", [])
            else:
                # OpenBao KV에 없음 → Inventory 기반 (collection_targets는 빈 값, report 태스크에서 fallback)
                account_hosts = inventory_hosts

            settings = {
                "openobserve": base_settings.get("openobserve", {}),
                "reference": base_settings.get("reference", {}),
                "mail_recipients": base_settings.get("mail_recipients", []),
                "asset_addresses": base_settings.get("asset_addresses", {}),
                "account_names": load_account_names(reader, account_hosts),
                "collection_targets": collection_targets,
            }

            return [settings]
        except OpenBaoError as exc:
            display.error(str(exc))  # 사유(문서 경로·키 이름)는 no_log와 무관하게 보인다. 값은 없다.
            raise AnsibleLookupError(str(exc)) from None
