"""Log Review Report 항목 정의(원본 host_audit_log_review_items). 데이터만 있다.

1부는 회사 로그·보안정책 검토결과 대장(AK-034)의 로그 검토 19개, 2부는 보안시스템 정책 적정성 9개 항목이고 순서·문구는
양식 그대로다. 3부는 로그 관리 상태다. 판정 함수가 없는 항목은 ``unavailable``(미구현)이 기본 상태다.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 항목 상태 다섯 가지: 자동 점검, 일부 자동, 사람 대조, 점검 불가(사유), 조회 실패(사유).
AUTO, PARTIAL, MANUAL, UNAVAILABLE, FAILED = "auto", "partial", "manual", "unavailable", "failed"
STATUSES = (AUTO, PARTIAL, MANUAL, UNAVAILABLE, FAILED)
STATUS_LABELS = {
    AUTO: "자동 점검",
    PARTIAL: "일부 자동",
    MANUAL: "사람 대조",
    UNAVAILABLE: "점검 불가",
    FAILED: "조회 실패",
}
STATUS_MEANINGS = {
    AUTO: "서버가 기준대로 끝까지 점검함",
    PARTIAL: "서버가 점검한 부분과 사람이 채울 부분이 섞임",
    MANUAL: "사람이 명단·화면과 직접 대조",
    UNAVAILABLE: "필요한 기록이 없어 점검하지 못함(이상 없음이 아님)",
    FAILED: "조회 중 오류가 남",
}
VERDICT_OK = "이상 없음"
VERDICT_CHECK = "확인 필요"

NOT_IMPLEMENTED = "미구현"
NOT_COLLECTED = "애플리케이션 접속기록·업무 기록 미수집"
POLICY_MANUAL = "점검자가 방화벽 정책을 직접 보고 기입(자동 조회 없음)"

# 각주(쪽 끝). 번호는 보고서에서 처음 쓰인 순서로 붙는다.
FOOTNOTES = {
    "readonly": "조회 전용: 보고서는 OpenObserve에 POST _search(검색)만 호출한다. 오픈소스 OpenObserve는 서버가 조회 전용 "
    "권한을 강제하지 못해, 이 프로젝트가 그 경로 외에는 부르지 않는 방식으로 막는다.",
    "logs": "로그 종류: 보안 로그(security_logs: 로그인·sudo 등, 조건 예 event_action=ssh_login·event_outcome=success). "
    "OpenObserve 화면에서 같은 이름으로 재현할 수 있다.",
    "location": "접속 위치: 로그인이 들어온 출발지 IP. 허용 목록은 IP 또는 IP 대역(CIDR)으로 적는다.",
}
# 항목 키 → 각주 키(본문 순서). 항목의 '점검 방법' 끝에 [번호]로 붙는다.
REFS = {
    "part1.relogin_from_managed_host": ["logs", "location"],
    "part1.unauthorized_source": ["logs", "location"],
    "part1.multi_source_login": ["logs", "location"],
}


@dataclass(frozen=True)
class ItemDef:
    no: int
    key: str
    title: str
    method: str = ""
    criterion: str = ""
    default_status: str = UNAVAILABLE
    default_reason: str = NOT_IMPLEMENTED


def split_summary(summary: str) -> list[str]:
    """요약 문자열을 ' · '로 나눈 목록. 보고서는 이 목록을 '-' 줄로 그린다."""
    return [p.strip() for p in (summary or "").split(" · ") if p.strip()]


def result(
    status: str,
    verdict: str = "",
    reason: str = "",
    summary: str = "",
    columns: list[str] | None = None,
    rows: list[list[Any]] | None = None,
    method: str = "",
    criterion: str = "",
    verdict_note: str = "",
) -> dict[str, Any]:
    """판정 함수가 돌려주는 값. ``verdict``(이상 없음/확인 필요)는 auto·partial일 때만 남는다."""
    return {
        "status": status,
        "verdict": verdict if status in (AUTO, PARTIAL) else "",
        "reason": reason,
        "summary": summary,
        "summary_lines": split_summary(summary),
        "verdict_note": verdict_note,
        "columns": list(columns or []),
        "rows": [list(r) for r in (rows or [])],
        "method": method,
        "criterion": criterion,
    }


def failed(reason: str) -> dict[str, Any]:
    return result(FAILED, reason=reason)


def unavailable(reason: str) -> dict[str, Any]:
    return result(UNAVAILABLE, reason=reason)


def _not_collected(no: int, key: str, title: str) -> ItemDef:
    return ItemDef(
        no,
        key,
        title,
        method="애플리케이션(개인정보처리시스템)의 조회·다운로드·업무 기록이 필요하다",
        default_reason=NOT_COLLECTED,
    )


def _policy(no: int, key: str, title: str) -> ItemDef:
    return ItemDef(
        no,
        key,
        title,
        method="방화벽(FortiGate) 정책 목록과 Hit-Count를 점검자가 확인",
        default_status=MANUAL,
        default_reason=POLICY_MANUAL,
    )


PART1 = (
    ItemDef(1, "part1.unauthorized_account", "접근권한이 부여되지 않은 계정으로 접속한 행위"),
    ItemDef(2, "part1.login_failures", "접근권한이 부여된 계정으로 로그인 연속 실패한 경우"),
    ItemDef(3, "part1.off_hours_login", "출근시간 전, 퇴근시간 후, 새벽시간, 휴무일 등 업무시간 외 접속한 경우"),
    ItemDef(
        4, "part1.off_hours_privilege", "출근시간 전, 퇴근시간 후, 새벽시간, 휴무일 등 업무시간 외 권한변경한 경우"
    ),
    ItemDef(5, "part1.absentee_login", "휴직자 또는 휴가자 등의 접속한 행위"),
    ItemDef(
        6,
        "part1.relogin_from_managed_host",
        "로그인 후에 다른 시스템으로 재 로그인 시도한 경우",
        method="서버 sshd 로그인 성공 중 접속 위치가 관리 서버 주소(인벤토리 계산 + 작업 설정 문서의 내부 주소 대응)인 것",
        criterion="다른 관리 호스트에서 온 로그인 성공이 있으면 확인 필요",
    ),
    ItemDef(
        7,
        "part1.unauthorized_source",
        "인가되지 않은 단말기 또는 지역/IP에서 접속한 행위",
        method="서버 sshd 로그인 성공의 접속 위치를 작업 설정 문서의 허용된 접속 위치(IP) 목록과 대조",
        criterion="허용된 접속 위치(IP) 목록 밖(관리 서버 주소 제외)에서 온 로그인 성공이 있으면 확인 필요",
    ),
    _not_collected(8, "part1.specific_record_lookup", "특정 정보에 대해 조회한 행위"),
    _not_collected(9, "part1.excessive_lookup", "개인정보를 과다 조회한 행위"),
    _not_collected(10, "part1.lookup_surge", "개인정보 조회가 급증한 경우"),
    _not_collected(11, "part1.bulk_operation", "대량의 정보에 대한 조회, 정정, 다운로드, 삭제 등의 행위"),
    ItemDef(
        12,
        "part1.multi_source_login",
        "짧은 시간(2분 내외)에 하나의 계정으로 여러 지역(IP)에서 접속한 행위",
        method="서버 sshd 로그인 성공을 계정·접속 위치별 시각으로 모아 같은 계정의 다른 접속 위치 간격을 잰다",
        criterion="같은 계정이 2분 안에 접속 위치 2개 이상에서 로그인 성공하면 확인 필요",
    ),
    ItemDef(13, "part1.command_burst", "짧은 시간(2분 내외)에 정상적인 명령어 집중 진행 등"),
    _not_collected(14, "part1.download_reason", "기준이상으로 개인정보 다운로드한 건에 대한 사유확인"),
    _not_collected(15, "part1.self_lookup", "본인 정보를 1일간 2회 이상 조회한 행위"),
    _not_collected(16, "part1.employee_lookup", "재직자 정보를 조회한 행위"),
    _not_collected(17, "part1.family_lookup", "임직원 가족 정보를 조회한 행위"),
    _not_collected(18, "part1.unapproved_work", "수행업무 중 승인내역이 없는 업무(예외사용 적용 등)를 진행한 경우"),
    _not_collected(19, "part1.unfit_attachment", "수행업무 중 적합하지 않은 파일을 첨부하여 진행한 경우"),
)

PART2 = (
    _policy(1, "part2.unused_policy", "장기간 사용하지 않는 정책(Hit-Count가 0 등) 존재"),
    _policy(2, "part2.departed_owner_policy", "퇴직 또는 직무변경에 따른 불필요 정책 존재"),
    _policy(3, "part2.test_policy", "불필요한 테스트 정책 존재"),
    _policy(4, "part2.over_permissive_policy", "과다 허용(Any 서비스, 전체대역 허용 등) 정책 존재"),
    _policy(5, "part2.expired_policy", "사용기간을 초과한 정책이 존재"),
    _policy(6, "part2.duplicate_policy", "중복되는 정책"),
    _policy(7, "part2.unused_ip_policy", "사용하지 않는 IP 정책 존재"),
    _policy(8, "part2.unused_range_policy", "미사용하는 IP대역이 포함된 정책 존재"),
    _policy(9, "part2.unneeded_destination_policy", "불필요한 목적지 정책 존재"),
)

PART3 = (
    ItemDef(1, "part3.collection_gap", "로그가 없는 날(전월 로그가 없거나 일부 날짜가 빈 서버·장비)"),
    ItemDef(2, "part3.retention", "로그 보존 기간"),
    ItemDef(3, "part3.time_sync", "시각 동기 상태"),
    ItemDef(4, "part3.backup", "전월 백업 결과"),
    ItemDef(5, "part3.alert_history", "알림 이력"),
    ItemDef(6, "part3.previous_signed_copy", "전월 보고서 서명본 등록"),
)

PART4 = (
    ItemDef(
        41,
        "part4.unauthorized_access",
        "미등록 사용자의 저장소 접근(clone/fetch/pull)",
        method="Forgejo 로그 중 clone/fetch/pull 이력을 등록된 개발자 목록과 대조",
        criterion="등록된 개발자 목록 밖 사용자의 저장소 접근이 있으면 확인 필요",
    ),
    ItemDef(
        42,
        "part4.permission_change",
        "저장소 권한 변경 이력",
        method="Forgejo 로그 중 저장소 권한(추가/삭제/수정) 변경 이력 검토",
        criterion="권한 변경 이력이 있으면 확인 필요(정당한 변경인지 검토)",
    ),
    ItemDef(
        43,
        "part4.off_hours_push",
        "업무시간 외 소스코드 push/merge",
        method="Forgejo 로그 중 push/merge 이력의 시각을 업무시간·공휴일과 대조",
        criterion="평일 업무시간 밖·주말·공휴일에 push/merge가 있으면 확인 필요",
    ),
    ItemDef(
        44,
        "part4.force_push",
        "강제 push(force push) 감지",
        method="Forgejo 로그 중 forced=true인 push 이력 검토",
        criterion="강제 push가 있으면 확인 필요(기존 이력 덮어쓰기 위험)",
    ),
    ItemDef(
        45,
        "part4.push_burst",
        "짧은 시간 과도한 push",
        method="같은 사용자의 push 이력을 시간 순으로 모아 N분 내 M회 이상인 경우 탐지",
        criterion="같은 사용자가 10분 안에 10회 이상 push하면 확인 필요",
    ),
    ItemDef(
        46,
        "part4.repo_deletion",
        "저장소 삭제·이름 변경",
        method="Forgejo 로그 중 저장소 삭제·이름 변경 이력 검토",
        criterion="저장소 삭제·이름 변경이 있으면 확인 필요(삭제는 복구 불가)",
    ),
)
