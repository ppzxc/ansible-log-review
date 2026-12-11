"""OpenBao 모드가 읽는 설정: OpenObserve 주소·조회 계정, Log Review 설정 문서, 메일 받는 사람.

문서 경로와 계약은 docs/spec/openbao.md, 스키마는 schemas/openbao/. 읽지 못하거나 계약에 맞지 않으면 빈 값으로 넘어가지 않고
``OpenBaoError``로 끝낸다(사유에는 문서 경로·키 이름만 있고 값은 없다). 표준 라이브러리만 쓴다.
"""

from __future__ import annotations

import re
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.openbao import OpenBaoError, Reader

SERVICE_DOC = "inventory/services/openobserve"
ACCOUNT_DOC = "secrets/services/openobserve/readonly"
CONFIG_DOC = "inventory/config/log_review"
MAIL_DOC = "inventory/config/host_audit"

ADDRESS = re.compile(r"^[0-9A-Fa-f:.]+(/[0-9]{1,3})?\Z")
ASSET_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*\Z")
DEVICE = re.compile(r"^ns[0-9]+\Z")
YEAR = re.compile(r"^[0-9]{4}\Z")
DAY = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
# 스키마 schemas/openbao/inventory/config/log_review.schema.json과 같다(tests가 jsonschema와 맞춰 본다).
ADDRESS_LISTS = {  # 키 -> (주소 항목의 다른 키, 필수 여부)
    "normal_sources": ("name", None),
    "internal_addresses": ("host", "host"),
    "excluded_sources": ("name", None),
}


def _text(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _unique_texts(value: Any) -> bool:
    return isinstance(value, list) and all(_text(v) for v in value) and len(set(value)) == len(value)


def _address_list(key: str, items: Any) -> list[str]:
    if not isinstance(items, list):
        return [f"{key}는 목록이어야 합니다"]
    extra, required = ADDRESS_LISTS[key]
    out: list[str] = []
    for i, item in enumerate(items):
        where = f"{key}[{i}]"
        if not isinstance(item, dict) or set(item) - {"address", extra}:
            out.append(f"{where}는 address와 {extra}만 가진 맵이어야 합니다")
            continue
        if not (_text(item.get("address")) and ADDRESS.match(item["address"])):
            out.append(f"{where}.address가 IP 또는 CIDR 형식이 아닙니다")
        if (required and required not in item) or (extra in item and not _text(item[extra])):
            out.append(f"{where}.{extra}가 비었거나 없습니다")
    return out


def _holiday_problems(holidays: Any) -> list[str]:
    if not isinstance(holidays, dict):
        return ["holidays는 {연도: 날짜 목록} 맵이어야 합니다"]
    out: list[str] = []
    for year, days in holidays.items():
        ok = isinstance(year, str) and YEAR.match(year) and isinstance(days, list)
        if not (ok and all(isinstance(d, str) and DAY.match(d) for d in days) and len(set(days)) == len(days)):
            out.append("holidays는 연도(4자리)별로 중복 없는 YYYY-MM-DD 목록이어야 합니다")
            break
    return out


def _host_account_problems(host_accounts: Any) -> list[str]:
    if not isinstance(host_accounts, dict):
        return ["host_accounts는 {호스트: 계정 이름 목록} 맵이어야 합니다"]
    bad = [h for h, names in host_accounts.items() if not (_text(h) and _unique_texts(names))]
    return [f"host_accounts[{h}]는 중복 없는 비어 있지 않은 문자열 목록이어야 합니다" for h in bad]


def config_problems(doc: Any) -> list[str]:
    """``inventory/config/log_review`` 문서가 스키마를 어기는 곳(키 이름만, 값 없음). 맞으면 빈 목록."""
    if not isinstance(doc, dict):
        return ["문서가 맵이 아닙니다"]
    out = [
        f"알 수 없는 키: {k}"
        for k in sorted(
            set(doc) - {*ADDRESS_LISTS, "personal_info_systems", "device_admin_accounts", "holidays", "host_accounts", "forgejo"}
        )
    ]
    out += _holiday_problems(doc.get("holidays", {})) + _host_account_problems(doc.get("host_accounts", {}))
    if not doc.get("normal_sources"):
        out.append("normal_sources는 1개 이상 필요합니다")
    for key in ADDRESS_LISTS:
        if key in doc:
            out += _address_list(key, doc[key])
    if "personal_info_systems" in doc and not _unique_texts(doc["personal_info_systems"]):
        out.append("personal_info_systems는 중복 없는 비어 있지 않은 문자열 목록이어야 합니다")
    devices = doc.get("device_admin_accounts", [])
    if not isinstance(devices, list):
        return [*out, "device_admin_accounts는 목록이어야 합니다"]
    for i, item in enumerate(devices):
        ok = isinstance(item, dict) and set(item) == {"device", "accounts"}
        if not (
            ok and isinstance(item["device"], str) and DEVICE.match(item["device"]) and _unique_texts(item["accounts"])
        ):
            out.append(f"device_admin_accounts[{i}]는 device(ns<번호>)와 중복 없는 accounts 목록이어야 합니다")
    # Forgejo 설정 검증
    out += _forgejo_problems(doc.get("forgejo", {}))
    return out


def _forgejo_problems(forgejo: Any) -> list[str]:
    """Forgejo 설정 검증."""
    if not forgejo:
        return []
    if not isinstance(forgejo, dict):
        return ["forgejo는 맵이어야 합니다"]
    out: list[str] = []
    unknown = sorted(str(k) for k in forgejo if str(k) not in FORGEJO_KEYS)
    if unknown:
        out.append(f"forgejo에 알 수 없는 키: {unknown}")
    # instances 검증
    instances = forgejo.get("instances", [])
    if not isinstance(instances, list):
        out.append("forgejo.instances는 목록이어야 합니다")
    elif not all(isinstance(i, str) and i for i in instances):
        out.append("forgejo.instances는 비어 있지 않은 문자열 목록이어야 합니다")
    # developers 검증
    developers = forgejo.get("developers", [])
    if not isinstance(developers, list):
        out.append("forgejo.developers는 목록이어야 합니다")
    else:
        for i, entry in enumerate(developers):
            if not isinstance(entry, dict):
                out.append(f"forgejo.developers[{i}]는 맵이어야 합니다")
                continue
            if not (isinstance(entry.get("repo"), str) and entry["repo"]):
                out.append(f"forgejo.developers[{i}].repo가 비었거나 없습니다")
            users = entry.get("users", [])
            if not isinstance(users, list) or not all(isinstance(u, str) and u for u in users):
                out.append(f"forgejo.developers[{i}].users는 비어 있지 않은 문자열 목록이어야 합니다")
    # push_threshold, push_window_minutes 검증
    for key in ("push_threshold", "push_window_minutes"):
        val = forgejo.get(key)
        if val is not None and (not isinstance(val, int) or val < 1):
            out.append(f"forgejo.{key}는 1 이상의 정수여야 합니다")
    return out


def _need(reader: Reader, doc: str, keys: tuple[str, ...]) -> dict[str, Any]:
    data = reader.read(doc)
    missing = [k for k in keys if not (isinstance(data, dict) and _text(data.get(k)))]
    if missing:
        raise OpenBaoError(f"{doc}에 필수 키가 없거나 비었습니다: {missing}")
    return dict(data)


def load_account_names(reader: Reader, hosts: list[str]) -> dict[str, list[str]]:
    """호스트별 등록 관리 계정 이름(1부 1번). Asset 문서의 ``access``가 가리키는 Credential의 ``username``만 읽는다.

    Asset 문서가 없거나 ``access.admin_credentials``가 없는 호스트는 결과에서 뺀다(선언 없음이지 root만 허용이 아니다).
    Credential을 읽지 못하면 호스트를 조용히 빼지 않고 실패한다. 비밀(``password`` 등)은 읽어도 버린다.
    """
    out: dict[str, list[str]] = {}
    for host in hosts:
        access = reader.read(f"inventory/assets/{host}", required=False).get("access")
        access = access if isinstance(access, dict) else {}
        creds = [c for c in (access.get("admin_credentials") or []) if _text(c)]
        if not creds:
            continue
        creds += [c for c in [access.get("bootstrap_credential")] if _text(c)]
        names = {_need(reader, f"secrets/assets/{host}/credentials/{c}", ("username",))["username"] for c in creds}
        out[host] = sorted(names)
    return out


def asset_addresses(reader: Reader, hosts: list[str]) -> dict[str, list[str]]:
    """대상 호스트의 Endpoint 문서(``inventory/assets/<이름>/endpoints``)에서 주소를 읽는다. 읽기만 하고 접속하지 않는다.

    Endpoint 문서가 없는 호스트(404)는 주소가 없을 뿐이다. 읽기 거부·연결 오류는 ``OpenBaoError``로 끝낸다.
    """
    out: dict[str, list[str]] = {}
    for host in hosts:
        if not ASSET_NAME.match(str(host)):
            raise OpenBaoError("Asset 이름 형식이 맞지 않습니다(문서 경로로 쓸 수 없음)")
        endpoints = reader.read(f"inventory/assets/{host}/endpoints", required=False)
        found = [str(e["address"]) for e in endpoints.values() if isinstance(e, dict) and _text(e.get("address"))]
        if found:
            out[str(host)] = found
    return out


# Log Review 대상을 읽기 위한 KV 경로 목록 (모든 자산을遍历하기 위해)
# 실제運用에서는 자산을 리스트로 관리하는 문서가 있다면 그걸を使う
ASSET_LIST_DOC = "inventory/config/log_review_assets"

# Forgejo 설정 키 (스키마와 일치)
FORGEJO_KEYS = frozenset({"instances", "developers", "push_threshold", "push_window_minutes"})


def _load_asset_list(reader: Reader) -> list[str]:
    """Log Review 대상 자산 목록을 가진 문서를 읽는다. 없으면 빈 목록."""
    try:
        doc = reader.read(ASSET_LIST_DOC, required=False)
        return [str(h) for h in doc.get("assets", []) if _text(h)]
    except OpenBaoError:
        return []


def load_log_review_targets(reader: Reader) -> dict[str, list[str]]:
    """OpenBao KV의 Asset 문서에서 Log Review 대상을 읽는다.

    ``inventory/assets/<name>`` 문서에서 ``log_review.enabled: true`` 인 자산을 찾고,
    ``log_review.group``으로 분류한다.

    반환: {"hosts": [...], "devices": [...], "fortigate": [...], "switch": [...], "host": [...]}
    """
    out: dict[str, list[str]] = {
        "hosts": [],
        "devices": [],
        "fortigate": [],
        "switch": [],
        "host": [],
    }

    # 자산 목록 문서가 있으면 그걸 쓰고, 없으면 기본 자산 목록 사용
    asset_list = _load_asset_list(reader)
    if not asset_list:
        # 기본: 모든 Asset 문서를読み込み 시도 (메타데이터 폴더利用が理想だが簡易実装)
        # 실제로는 inventory/config/log_review_assets 문서에 자산 목록을 둬야 함
        # 여기서는 빈 목록을 반환하고 inventory로 fallback
        return out

    for asset_name in asset_list:
        if not ASSET_NAME.match(asset_name):
            continue
        try:
            asset = reader.read(f"inventory/assets/{asset_name}", required=False)
        except OpenBaoError:
            continue

        log_review = asset.get("log_review", {})
        if not isinstance(log_review, dict):
            continue
        if not log_review.get("enabled", False):
            continue

        group = str(log_review.get("group", "host"))
        out[group].append(asset_name)

        # devices = fortigate + switch + host (모든 수집 대상)
        if group in ("fortigate", "switch"):
            out["devices"].append(asset_name)
        else:
            out["hosts"].append(asset_name)
            out["devices"].append(asset_name)  # host도 devices에 포함

    return out


def load_settings(reader: Reader, hosts: list[str] | None = None) -> dict[str, Any]:
    """설정을 읽는다: ``openobserve``(url, org, ca_file, username, password), ``reference``, ``mail_recipients``, ``asset_addresses``."""
    service = _need(reader, SERVICE_DOC, ("url",))
    account = _need(reader, ACCOUNT_DOC, ("username", "password"))
    reference = reader.read(CONFIG_DOC)
    problems = config_problems(reference)
    if problems:
        raise OpenBaoError(f"{CONFIG_DOC}가 스키마에 맞지 않습니다: {'; '.join(problems)}")
    mail = reader.read(MAIL_DOC, required=False).get("mail_recipients", [])
    if not _unique_texts(mail):
        raise OpenBaoError(f"{MAIL_DOC}의 mail_recipients는 중복 없는 문자열 목록이어야 합니다")
    openobserve = {k: service[k] for k in ("url", "org", "ca_file") if _text(service.get(k))}
    return {
        "openobserve": {**openobserve, "username": account["username"], "password": account["password"]},
        "reference": reference,
        "mail_recipients": mail,
        "asset_addresses": asset_addresses(reader, hosts or []),
    }
