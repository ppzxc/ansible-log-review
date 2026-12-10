# 4부 Forgejo(코드 저장소) 로그 검토

ISMS-P 2.8.5(소스 프로그램 관리) 기준에 따라 Forgejo(Git 서버) 로그를 점검한다. 비인가자 접근, 권한 변경, 업무시간 외 접근, 강제 push, 과도한 push, 저장소 삭제를 감지한다.

엔진: `plugins/module_utils/forgejo.py`. OpenObserve `forgejo_logs` 스트림(raw JSON 로그)을 조회한다.

## 항목

| 번호 | 항목 | 상태 | 검증 |
|-----|------|------|------|
| 41 | 미등록 사용자 저장소 접근 | 자동 점검. 등록된 개발자 목록이 없으면 일부 자동 | `tests/unit/test_forgejo.py` |
| 42 | 저장소 권한 변경 | 자동 점검 | `tests/unit/test_forgejo.py` |
| 43 | 업무시간 외 소스코드 push/merge | 자동 점검. 공휴일 목록이 없으면 일부 자동 | `tests/unit/test_forgejo.py` |
| 44 | 강제 push(force push) | 자동 점검 | `tests/unit/test_forgejo.py` |
| 45 | 짧은 시간 과도한 push | 자동 점검 | `tests/unit/test_forgejo.py` |
| 46 | 저장소 삭제·이름 변경 | 자동 점검 | `tests/unit/test_forgejo.py` |

## 입력

| 입력 | 인벤토리·환경 | OpenBao 모드 |
|-----|--------------|--------------|
| Forgejo 인스턴스 | 인벤토리 그룹 `log_review_forgejo`(관리번호 목록) | Asset 문서 `inventory/assets/<이름>` |
| 등록된 개발자 목록 | 기준 목록 문서 `log_review_reference.forgejo_developers`(`[{repo, users}]`) | 같음 |
| 과도한 push 임곗값 | `log_review_push_threshold`(기본 10회), `log_review_push_window_minutes`(기본 10분) | 인벤토리 변수 |
| 업무시간·공휴일 | `log_review_business_hours`(기본 8~20시), `log_review_holidays` | accounts.md와 같음 |

## 규칙

| Spec ID | 규칙 | 검증 |
|---------|------|------|
| `FGJ-001` | 41번은 저장소별 등록된 개발자 목록 밖 사용자의 clone/fetch/pull을 확인 필요로 낸다. 목록이 없으면 "등록된 개발자 목록 없음"으로 일부 자동이다 | `tests/unit/test_forgejo.py` |
| `FGJ-002` | 42번은 저장소 권한 변경(추가/삭제/수정) 이력을 낸다. 변경자, 대상 사용자, 권한 종류를 포함한다 | `tests/unit/test_forgejo.py` |
| `FGJ-003` | 43번은 평일 업무시간 밖·주말·공휴일의 push/merge를 낸다. 공휴일 목록이 없으면 일부 자동이다 | `tests/unit/test_forgejo.py` |
| `FGJ-004` | 44번은 force push(강제 push) 이력을 낸다. 저장소·브랜치·사용자·시각을 포함한다 | `tests/unit/test_forgejo.py` |
| `FGJ-005` | 45번은 같은 사용자가 `window_minutes`분 안에 `threshold`회 이상 push하면 확인 필요다 | `tests/unit/test_forgejo.py` |
| `FGJ-006` | 46번은 저장소 삭제·이름 변경 이력을 낸다. 삭제는 복구 불가하므로 확인 필요로 표시한다 | `tests/unit/test_forgejo.py` |
| `FGJ-007` | Forgejo 인스턴스 목록이 비었거나 설정이 없으면 모든 4부 항목은 `점검 불가(Forgejo 그룹 비어 있음)`다 | `tests/unit/test_forgejo.py` |
| `FGJ-008` | Forgejo 로그 스트림(`forgejo_logs`)이 없으면 모든 4부 항목은 `점검 불가(로그 스트림 없음)`다 | `tests/unit/test_forgejo.py` |
| `FGJ-009` | 41~46번의 상태와 결과 표는 golden(샘플 출력)과 같다 | `tests/unit/test_forgejo_golden.py` |
| `FGJ-010` | 수집 공백 Forgejo 인스턴스가 있으면 41~46번은 일부 자동이고 그 인스턴스를 요약에 적는다 | `tests/unit/test_forgejo.py` |

## 로그 스트림

Forgejo는 JSON 로그를 `forgejo_logs` 스트림으로 보낸다. 주요 필드:

| 필드 | 설명 | 예시 |
|------|------|------|
| `service_name` | `forgejo` | `forgejo` |
| `host_name` | Forgejo 인스턴스 관리번호 | `git001` |
| `event_name` | 이벤트 종류 | `git.clone`, `git.push`, `repo.edit`, `user.permission` |
| `user_name` | 사용자 ID | `devuser` |
| `repo_name` | 저장소 경로 | `team/project` |
| `ref_name` | 브랜치/태그 | `refs/heads/main` |
| `forced` | 강제 push 여부 | `true` |
| `old_commit` | 이전 커밋(강제 push 탐지용) | `abc123` |
| `new_commit` | 새 커밋 | `def456` |
| `permission` | 권한 종류 | `read`, `write`, `admin` |
| `_timestamp` | 이벤트 시각(μs) | `1698761234567890` |

## 판정 함수

```python
JUDGES = {
    "part4.unauthorized_access": judge_unauthorized_access,
    "part4.permission_change": judge_permission_change,
    "part4.off_hours_push": judge_off_hours_push,
    "part4.force_push": judge_force_push,
    "part4.push_burst": judge_push_burst,
    "part4.repo_deletion": judge_repo_deletion,
}
```
