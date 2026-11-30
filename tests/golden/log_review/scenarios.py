"""Golden 특성화 시나리오 입력 (Spec #1 / Ticket #3). 가명 데이터만 쓴다.

각 시나리오는 원본 판정 엔진(infra-automation 68f1421)에 넣을 입력이다. 조회 응답은 조회 이름별 OpenObserve ``_search`` 응답
(``status``, ``json.hits``)이다. ``hits_repeat``는 한도 도달 사례용: 캡처가 ``times``(``"size"`` = 그 조회의 요청 한도)만큼 행을 복제한다.
캡처(``scripts/capture_golden_log_review.py``)가 이 파일의 ``SCENARIOS``를 ``inputs/*.json``으로, 원본 출력을 ``expected/*.json``으로 쓴다.

가명 규칙: 호스트 ``node-aNN``·장비 ``fw-a01``·``sw-a01``, 계정은 일반 이름, 주소는 RFC 5737(192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24)만 쓴다.
"""
from datetime import datetime, timedelta, timezone

KST = timezone(timedelta(hours=9))
STARTED = "2026-10-31T22:00:05Z"  # KST 2026-11-01 07:00 -> 점검 기간 2026-10 (31일)
GENERATED = "2026-10-31T22:10:00Z"
RUN_ID = "ha-20261031T220000Z"  # 원본은 ha- 접두어(의도된 이탈 3: 새 저장소는 lr-)
DAYS = ["2026-10-%02d" % d for d in range(1, 32)]
HOSTS = ["node-a01", "node-a02", "node-a03", "node-a04"]
SHA = "a" * 64


def us(text):
    """KST 'YYYY-MM-DD HH:MM' -> 마이크로초(UTC epoch)."""
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M").replace(tzinfo=KST).timestamp()) * 1000000


def ok(hits):
    return {"status": 200, "json": {"hits": hits}}


def fail(status):
    return {"status": status}


def daily(names, skip=None, records=100):
    skip = skip or {}
    return [{"name": n, "day": d, "records": records} for n in names for d in DAYS if d not in skip.get(n, ())]


def backups(names, skip=None):
    skip = skip or {}
    return [{"name": n, "day": d, "success": True, "runs": 1} for n in names for d in DAYS if d not in skip.get(n, ())]


EMPTY_QUERIES = [
    "accounts_ssh_success_hourly", "accounts_ssh_failure_minutely", "accounts_ssh_invalid_user",
    "accounts_privilege_hourly", "accounts_account_change_hourly", "source_logins", "source_login_minutes",
    "command_burst_sudo_minutely", "device_fortigate_logins", "device_fortigate_changes",
    "device_switch_login_failures", "device_switch_config_changes", "status_backup_other_failures",
]


def _base_responses():
    r = {n: ok([]) for n in EMPTY_QUERIES}
    r["collection_hosts_daily"] = ok(daily(HOSTS))
    r["collection_switch_daily"] = ok(daily(["sw-a01"]))
    r["collection_fortigate_daily"] = ok(daily(["fw-a01"]))
    r["status_time_sync"] = ok([{"name": h, "sync_status": "synced", "readings": 8000, "max_offset_ms": 120} for h in HOSTS])
    r["status_backup_daily"] = ok(backups(HOSTS))
    return r


def _settings():
    return {
        "collection_targets": {"hosts": HOSTS, "devices": ["fw-a01", "sw-a01"]},
        "accounts": {"business_hours": {"start": 8, "end": 20}, "holidays": {"2026": ["2026-10-09"]},
                     "failure_threshold": 5, "failure_window_minutes": 10},
        "personal_info_systems": ["node-a02"],
        "sources": {
            "reference": {
                "normal_sources": [{"address": "203.0.113.0/24", "name": "사무실"}],
                "internal_addresses": [{"address": "192.0.2.200", "host": "node-a04"}],
                "personal_info_systems": ["node-a02"],
                "excluded_sources": [{"address": "192.0.2.250", "name": "러너"}],
            },
            "window_seconds": 120, "min_sources": 2,
        },
        "command_burst": {"threshold": 30, "window_minutes": 2},
        "devices": {
            "fortigate": ["fw-a01"], "switch": ["sw-a01"],
            "parsing": {
                "fortigate": {k: "auto" for k in (
                    "part1.unauthorized_account", "part1.login_failures", "part1.off_hours_login",
                    "part1.off_hours_privilege", "part1.unauthorized_source", "part1.multi_source_login")},
                "switch": {"part1.login_failures": "partial", "part1.off_hours_privilege": "partial"},
            },
            "admin_accounts": [{"device": "fw-a01", "accounts": ["fwadmin"]}],
        },
        "log_management": {
            "retention_days": {"security_logs": 365, "system_logs": 365, "host_status_logs": 365, "backup_logs": 180},
            "personal_info_system": False, "time_sync_max_offset_ms": 1000,
        },
    }


# 호스트 기록(접속 해석 결과의 가명판). 원본 필터 host_audit_log_review_account_hosts·managed_addresses가 먹는 입력.
ACCOUNT_SOURCES = {
    "node-a01": {"resolved": True, "accounts": [{"name": "ops1"}, {"name": "ops2", "state": "absent"}], "admin_users": [],
                 "bootstrap": "deploy", "agents_only": False},
    "node-a02": {"resolved": True, "accounts": ["ops1"], "admin_users": [], "bootstrap": "deploy", "agents_only": False},
    "node-a03": {"resolved": True, "accounts": [], "admin_users": [], "bootstrap": "", "agents_only": True},
    "node-a04": {"resolved": True, "accounts": [{"name": "ops1"}], "admin_users": ["ops2"], "bootstrap": "deploy",
                 "agents_only": False},
}
ASSET_INVENTORY_HOSTS = [{"host": "node-a03", "collected": True, "accounts": [{"name": "agentadmin"}]}]
HOST_RECORDS = [
    {"inventory_hostname": "node-a01", "declared": {"ip": "192.0.2.11"}, "identity": {"ips": ["192.0.2.11", "127.0.0.1"]}},
    {"inventory_hostname": "node-a03", "declared": {"ip": "192.0.2.10"}, "identity": {"ips": ["192.0.2.10"]}},
    {"inventory_hostname": "node-a02", "declared": {"ip": "192.0.2.12"}, "identity": {"ips": ["192.0.2.12", "192.0.2.99"]}},
    {"inventory_hostname": "node-a04", "declared": {"ip": "192.0.2.99"}, "identity": {"ips": []}},  # 192.0.2.99는 두 호스트 -> 제외
]
DECLARED_ADDRESSES = {"sw-a01": ["198.51.100.5"]}

PREV_POINTERS = [
    {"run_id": "ha-20260930T220000Z", "run_kind": "scheduled", "started_at": "2026-09-30T22:00:03Z"},
    {"run_id": "ha-20261015T010000Z", "run_kind": "on_demand", "started_at": "2026-10-15T01:00:00Z"},
]
PREV_RECORD = {"schema_version": 1, "run_id": "ha-20260930T220000Z", "review_month": "2026-09",
               "file_key": "2026-10/ha-20260930T220000Z/signed/host-audit-ha-20260930T220000Z-log-review-signed.pdf",
               "sha256": SHA, "size": 123456, "registered_at": "2026-10-05T03:00:00Z"}


def _findings_responses():
    r = _base_responses()
    r["accounts_ssh_success_hourly"] = ok([
        {"host": "node-a01", "user": "ops1", "hour": "2026-10-12 10", "logins": 12},
        {"host": "node-a01", "user": "intruder", "hour": "2026-10-13 03", "logins": 2},
        {"host": "node-a02", "user": "ops1", "hour": "2026-10-10 22", "logins": 3},
        {"host": "node-a02", "user": "ops2", "hour": "2026-10-14 11", "logins": 1},
        {"host": "node-a03", "user": "agentadmin", "hour": "2026-10-09 11", "logins": 1},
        {"host": "node-a04", "user": "ops1", "hour": "2026-10-14 09", "logins": 5},
    ])
    r["accounts_ssh_invalid_user"] = ok([{"host": "node-a01", "attempts": 420, "users": 30, "sources": 12}])
    r["accounts_ssh_failure_minutely"] = ok([
        {"host": "node-a01", "user": "ops1", "minute": "2026-10-15 14:0%d" % m, "failures": 2} for m in range(6)
    ] + [{"host": "node-a02", "user": "ops1", "minute": "2026-10-16 09:00", "failures": 1}])
    r["accounts_privilege_hourly"] = ok([
        {"host": "node-a01", "user": "ops1", "action": "sudo", "hour": "2026-10-15 23", "runs": 4, "automation": 0},
        {"host": "node-a01", "user": "deploy", "action": "sudo", "hour": "2026-10-17 02", "runs": 10, "automation": 10},
        {"host": "node-a02", "user": "ops1", "action": "su", "hour": "2026-10-11 09", "runs": 2, "automation": 0},
    ])
    r["accounts_account_change_hourly"] = ok([
        {"host": "node-a02", "kind": "ADD_USER", "actor": "ops1", "hour": "2026-10-18 01", "changes": 1}])
    r["source_logins"] = ok([
        {"host_name": "node-a01", "user_name": "ops1", "source_address": "203.0.113.10", "logins": 40,
         "first_us": us("2026-10-01 09:00"), "last_us": us("2026-10-30 18:00")},
        {"host_name": "node-a02", "user_name": "ops1", "source_address": "192.0.2.10", "logins": 6,
         "first_us": us("2026-10-05 10:00"), "last_us": us("2026-10-06 10:00")},
        {"host_name": "node-a01", "user_name": "ops2", "source_address": "198.51.100.77", "logins": 3,
         "first_us": us("2026-10-20 09:01"), "last_us": us("2026-10-20 09:01")},
        {"host_name": "node-a03", "user_name": "ops1", "source_address": "192.0.2.250", "logins": 9,
         "first_us": us("2026-10-02 08:00"), "last_us": us("2026-10-28 08:00")},
        {"host_name": "node-a04", "user_name": "ops1", "source_address": "::ffff:203.0.113.20", "logins": 4,
         "first_us": us("2026-10-14 09:00"), "last_us": us("2026-10-14 09:30")},
        {"host_name": "node-a04", "user_name": "ops1", "source_address": "192.0.2.200", "logins": 1,
         "first_us": us("2026-10-14 09:40"), "last_us": us("2026-10-14 09:40")},
    ])
    r["source_login_minutes"] = ok([
        {"user_name": "ops1", "source_address": "203.0.113.10", "minute": "2026-10-20 09:00", "logins": 1,
         "first_us": us("2026-10-20 09:00"), "last_us": us("2026-10-20 09:00")},
        {"user_name": "ops1", "source_address": "198.51.100.77", "minute": "2026-10-20 09:01", "logins": 1,
         "first_us": us("2026-10-20 09:01"), "last_us": us("2026-10-20 09:01")},
        {"user_name": "ops2", "source_address": "203.0.113.11", "minute": "2026-10-21 10:00", "logins": 1,
         "first_us": us("2026-10-21 10:00"), "last_us": us("2026-10-21 10:00")},
    ])
    r["command_burst_sudo_minutely"] = ok([
        {"host": "node-a01", "user": "ops1", "minute": "2026-10-21 11:00", "runs": 20},
        {"host": "node-a01", "user": "ops1", "minute": "2026-10-21 11:01", "runs": 15},
        {"host": "node-a02", "user": "ops2", "minute": "2026-10-22 11:00", "runs": 3},
    ])
    r["device_fortigate_logins"] = ok(
        [{"device": "fw-a01", "user": "fwadmin", "source": "203.0.113.10", "minute": "2026-10-12 10:05", "outcome": "success",
          "logins": 1, "first_us": us("2026-10-12 10:05"), "last_us": us("2026-10-12 10:05")},
         {"device": "fw-a01", "user": "guest", "source": "198.51.100.77", "minute": "2026-10-13 03:10", "outcome": "success",
          "logins": 1, "first_us": us("2026-10-13 03:10"), "last_us": us("2026-10-13 03:10")},
         {"device": "fw-a01", "user": "fwadmin", "source": "203.0.113.11", "minute": "2026-10-13 03:11", "outcome": "success",
          "logins": 1, "first_us": us("2026-10-13 03:11"), "last_us": us("2026-10-13 03:11")},
         {"device": "fw-a01", "user": "fwadmin", "source": "198.51.100.77", "minute": "2026-10-13 03:12", "outcome": "success",
          "logins": 1, "first_us": us("2026-10-13 03:12"), "last_us": us("2026-10-13 03:12")},
         {"device": "fw-a01", "user": "fwadmin", "source": "203.0.113.10", "minute": "2026-10-14 12:00", "outcome": "failure",
          "logins": 3, "first_us": us("2026-10-14 12:00"), "last_us": us("2026-10-14 12:00")},
         {"device": "fw-a01", "user": "fwadmin", "source": "203.0.113.10", "minute": "2026-10-14 12:01", "outcome": "failure",
          "logins": 3, "first_us": us("2026-10-14 12:01"), "last_us": us("2026-10-14 12:01")},
         {"device": "fw-a01", "user": "fwadmin", "source": "203.0.113.10", "minute": "2026-10-14 13:00", "outcome": "",
          "logins": 2, "first_us": us("2026-10-14 13:00"), "last_us": us("2026-10-14 13:00")}])
    r["device_fortigate_changes"] = ok([
        {"device": "fw-a01", "user": "fwadmin", "hour": "2026-10-18 02", "target": "admin", "via": "", "changes": 1},
        {"device": "fw-a01", "user": "fwadmin", "hour": "2026-10-18 03", "target": "config", "via": "", "changes": 4},
        {"device": "fw-a01", "user": "system", "hour": "2026-10-18 04", "target": "config", "via": "ha", "changes": 2},
    ])
    r["device_switch_login_failures"] = ok([
        {"device": "sw-a01", "minute": "2026-10-16 03:00", "failures": 4},
        {"device": "sw-a01", "minute": "2026-10-16 03:02", "failures": 4}])
    r["device_switch_config_changes"] = ok([{"device": "sw-a01", "hour": "2026-10-19 23", "changes": 2}])
    skip_a03 = {"node-a03": {"2026-10-20", "2026-10-21", "2026-10-22", "2026-10-25"}}
    r["collection_hosts_daily"] = ok(daily([h for h in HOSTS if h != "node-a04"], skip=skip_a03))  # node-a04: 기간 내내 없음
    r["collection_fortigate_daily"] = ok(daily(["fw-a01"], skip={"fw-a01": {"2026-10-31"}}))
    r["status_time_sync"] = ok([
        {"name": "node-a01", "sync_status": "synced", "readings": 8000, "max_offset_ms": 120},
        {"name": "node-a02", "sync_status": "synced", "readings": 7000, "max_offset_ms": 90},
        {"name": "node-a02", "sync_status": "unsynced", "readings": 5, "max_offset_ms": "3500.4"},
        {"name": "node-a03", "sync_status": "no_tool", "readings": 100, "max_offset_ms": None}])
    r["status_backup_daily"] = ok(
        backups(["node-a01"]) + backups(["node-a02"], skip={"node-a02": {"2026-10-05", "2026-10-06"}})
        + [{"name": "node-a02", "day": "2026-10-07", "success": False, "runs": 1}])
    r["status_backup_other_failures"] = ok([{"job": "check", "command": "integrity", "failures": 2}])
    return r


def _clean_responses():
    r = _base_responses()
    r["accounts_ssh_success_hourly"] = ok([
        {"host": "node-a01", "user": "ops1", "hour": "2026-10-12 10", "logins": 12},
        {"host": "node-a02", "user": "ops1", "hour": "2026-10-13 11", "logins": 3}])
    r["source_logins"] = ok([
        {"host_name": "node-a01", "user_name": "ops1", "source_address": "203.0.113.10", "logins": 12,
         "first_us": us("2026-10-12 10:00"), "last_us": us("2026-10-12 10:30")}])
    r["device_fortigate_logins"] = ok([
        {"device": "fw-a01", "user": "fwadmin", "source": "203.0.113.10", "minute": "2026-10-12 10:05", "outcome": "success",
         "logins": 1, "first_us": us("2026-10-12 10:05"), "last_us": us("2026-10-12 10:05")}])
    return r


def _partial_failure_responses():
    r = _findings_responses()
    r["accounts_ssh_failure_minutely"] = fail(500)  # 3번 아님: 2번 조회 실패
    r["accounts_privilege_hourly"] = fail(-1)  # 연결 불가·시간 초과 -> 4번 조회 실패
    r["device_fortigate_logins"] = fail(403)  # 장비 몫 조회 실패(인증·권한)
    r["status_backup_other_failures"] = {"status": 200, "json": {"hits_repeat": {"row": {"job": "check", "command": "x", "failures": 1},
                                                                                  "times": "size"}}}  # 한도 도달
    r["collection_switch_daily"] = fail(502)  # 장비 수집 공백을 알 수 없음
    r["source_login_minutes"] = {"status": 200, "json": {"unexpected": True}}  # 응답 형식 오류
    r["command_burst_sudo_minutely"] = {"skipped": True}  # 조회하지 않음
    return r


def _unconfigured():
    settings = {"collection_targets": {"hosts": [], "devices": []},
                "accounts": {"business_hours": {"start": 9, "end": 18}},  # 공휴일 목록 없음
                "sources": {"window_seconds": 120, "min_sources": 2}}  # reference 없음 -> 기준 목록 조회 실패
    r = _base_responses()
    r["accounts_ssh_success_hourly"] = ok([
        {"host": "node-a01", "user": "ops1", "hour": "2026-10-12 10", "logins": 12},
        {"host": "node-a03", "user": "agentadmin", "hour": "2026-10-13 10", "logins": 2},  # 등록 계정을 모르는 호스트
        {"host": "node-a09", "user": "ops1", "hour": "2026-10-14 10", "logins": 1}])  # 목록에 없는 호스트
    return settings, r


def _all_failed():
    return _base_responses()


def _meta(kind="scheduled"):
    return {"run_id": RUN_ID, "run_kind": kind, "started_at": STARTED, "generated_at": GENERATED, "timezone": "Asia/Seoul",
            "archive": "s3://example-bucket/2026-10/%s/" % RUN_ID}


def _scenario(name, description, responses, settings=None, prev=None, account_sources=None, problem=""):
    return {
        "name": name, "description": description, "meta": _meta(), "problem": problem, "responses": responses,
        "settings": settings if settings is not None else _settings(),
        "account_sources": ACCOUNT_SOURCES if account_sources is None else account_sources,
        "asset_inventory_hosts": ASSET_INVENTORY_HOSTS, "host_records": HOST_RECORDS, "declared_addresses": DECLARED_ADDRESSES,
        "previous_signed": prev,
    }


_PREV_OK = {"history": {"state": "ok", "reason": "", "pointers": PREV_POINTERS},
            "response": {"status": 200, "content": __import__("json").dumps(PREV_RECORD)}}
_PREV_NONE = {"history": {"state": "ok", "reason": "", "pointers": PREV_POINTERS}, "response": {"status": 404, "content": ""}}
_PREV_FIRST = {"history": {"state": "ok", "reason": "", "pointers": []}, "response": None}
_PREV_FAILED = {"history": {"state": "failed", "reason": "baseline/ 목록 조회 실패(status=403)", "pointers": []}, "response": None}

_un_settings, _un_responses = _unconfigured()
_unresolved = {"node-a01": {"resolved": False, "accounts": [], "admin_users": [], "bootstrap": "", "agents_only": False},
               "node-a03": {"resolved": True, "accounts": [], "admin_users": [], "bootstrap": "", "agents_only": True}}

SCENARIOS = [
    _scenario("findings", "모든 조회 성공. 1부 자동 항목마다 확인 필요 사례, 수집 공백, 시각 동기 확인 불가, 백업 누락, 전월 서명본 있음",
              _findings_responses(), prev=_PREV_OK),
    _scenario("clean", "모든 조회 성공, 이상 없음(공백·발견 없음), 전월 서명본 있음", _clean_responses(), prev=_PREV_OK),
    _scenario("partial_failures", "조회 일부 실패(HTTP 500·403·502, 연결 불가, 응답 형식 오류, 조회하지 않음, 한도 도달), 전월 서명본 없음(404)",
              _partial_failure_responses(), prev=_PREV_NONE),
    _scenario("unconfigured", "설정 없음: 수집 대상·기준 목록·보존 설정 없음, 등록 계정 미선언 호스트, 전월 정기 실행 없음",
              _un_responses, settings=_un_settings, prev=_PREV_FIRST, account_sources=_unresolved),
    _scenario("all_failed", "자격증명·주소 문서를 읽지 못해 모든 조회 실패, 전월 서명본 조회 실패", _all_failed(),
              prev=_PREV_FAILED, problem="OpenObserve 자격증명을 읽지 못함"),
]
