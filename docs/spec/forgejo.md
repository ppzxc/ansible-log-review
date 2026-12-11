# 4부 Forgejo(코드 저장소) 로그 검토

ISMS-P 2.8.5(소스 프로그램 관리) 기준에 따라 Forgejo(Git 서버) 로그를 점검한다. 비인가자 접근, 권한 변경, 업무시간 외 접근, 강제 push, 과도한 push, 저장소 삭제를 감지한다.

엔진: `plugins/module_utils/forgejo.py`. OpenObserve `app_logs` 스트림(HTTP access log)을 조회한다. Forgejo HTTP 로그를 파싱하여 Git 이벤트를 감지한다.

## 항목

| 번호 | 항목 | 상태 | 검증 |
|-----|------|------|------|
| 41 | 미등록 사용자 저장소 접근 | 자동 점검. 등록된 개발자 목록이 없으면 일부 자동 | `tests/unit/test_forgejo.py` |
| 42 | 저장소 권한 변경 | 점검 불가(audit log 미지원) | - |
| 43 | 업무시간 외 소스코드 push/merge | 자동 점검. 공휴일 목록이 없으면 일부 자동 | `tests/unit/test_forgejo.py` |
| 44 | 강제 push(force push) | 점검 불가(audit log 미지원) | - |
| 45 | 짧은 시간 과도한 push | 자동 점검 | `tests/unit/test_forgejo.py` |
| 46 | 저장소 삭제·이름 변경 | 점검 불가(audit log 미지원) | - |

## 제한사항

Forgejo v17은 구조화된 audit log를 지원하지 않는다. HTTP access log만 사용 가능하므로:

- **감지 가능**: clone/fetch/push, 사용자, 저장소, 시간
- **감지 불가**: 강제 push, 권한 변경, 저장소 삭제/이름 변경

Forgejo audit log 기능(issue #6982)이 구현되면 42, 44, 46번도 자동 점검이 가능하다.

## 입력

| 입력 | 인벤토리·환경 | OpenBao 모드 |
|-----|--------------|--------------|
| Forgejo 인스턴스 | 인벤토리 그룹 `log_review_forgejo`(관리번호 목록) | `inventory/config/log_review`의 `forgejo.instances` |
| 등록된 개발자 목록 | 기준 목록 문서 `log_review_reference.forgejo_developers`(`[{repo, users}]`) | `inventory/config/log_review`의 `forgejo.developers` |
| 과도한 push 임곗값 | `log_review_push_threshold`(기본 10회), `log_review_push_window_minutes`(기본 10분) | `inventory/config/log_review`의 `forgejo.push_threshold`, `forgejo.push_window_minutes` |
| 업무시간·공휴일 | `log_review_business_hours`(기본 8~20시), `log_review_holidays` | accounts.md와 같음 |

## 규칙

| Spec ID | 규칙 | 검증 |
|---------|------|------|
| `FGJ-001` | 41번은 저장소별 등록된 개발자 목록 밖 사용자의 clone/fetch를 확인 필요로 낸다. 목록이 없으면 "등록된 개발자 목록 없음"으로 일부 자동이다 | `tests/unit/test_forgejo.py` |
| `FGJ-002` | 42번은 `점검 불가(audit log 미지원)`다. Forgejo audit log 기능이 필요하다 | - |
| `FGJ-003` | 43번은 평일 업무시간 밖·주말·공휴일의 push를 낸다. 공휴일 목록이 없으면 일부 자동이다 | `tests/unit/test_forgejo.py` |
| `FGJ-004` | 44번은 `점검 불가(audit log 미지원)`다. Forgejo audit log 기능이 필요하다 | - |
| `FGJ-005` | 45번은 같은 사용자가 `window_minutes`분 안에 `threshold`회 이상 push하면 확인 필요다 | `tests/unit/test_forgejo.py` |
| `FGJ-006` | 46번은 `점검 불가(audit log 미지원)`다. Forgejo audit log 기능이 필요하다 | - |
| `FGJ-007` | Forgejo 인스턴스 목록이 비었거나 설정이 없으면 모든 4부 항목은 `점검 불가(Forgejo 그룹 비어 있음)`다 | `tests/unit/test_forgejo.py` |
| `FGJ-008` | app_logs 스트림이 없거나 app-forgejo 서비스 로그가 없으면 해당 항목은 점검 불가(로그 스트림 없음)다 | `tests/unit/test_forgejo.py` |
| `FGJ-009` | 41, 43, 45번의 상태와 결과 표는 golden(샘플 출력)과 같다 | `tests/unit/test_forgejo_golden.py` |
| `FGJ-010` | 수집 공백 Forgejo 인스턴스가 있으면 41, 43, 45번은 일부 자동이고 그 인스턴스를 요약에 적는다 | `tests/unit/test_forgejo.py` |

## 로그 스트림

Forgejo HTTP access log가 `app_logs` 스트림에 `service_name = 'app-forgejo'`로 수집된다.

### HTTP Log 예시

```
192.0.2.1 - forgejo-actions [08/Dec/2026:03:01:56 +0000] "POST /research-institute/idc-access/git-upload-pack HTTP/1.1" 200 252512 "" "git/2.56.1"
192.0.2.1 - idc-ledger-bot [08/Dec/2026:03:01:27 +0000] "POST /research-institute/idc-access.git/git-receive-pack HTTP/1.1" 200 50 "" "git/2.54.0"
```

### URL 패턴

| URL | 이벤트 |
|-----|--------|
| `/owner/repo/git-upload-pack` | clone/fetch (읽기) |
| `/owner/repo.git/git-upload-pack` | clone/fetch (읽기) |
| `/owner/repo/git-receive-pack` | push (쓰기) |
| `/owner/repo.git/git-receive-pack` | push (쓰기) |

### 사용자 추출

HTTP log에서 `- username -` 패턴으로 사용자를 추출한다. 사용자가 `-`면 인증하지 않은 요청(공개 저장소)이다.

### 필드 매핑

| HTTP Log | 추출 필드 |
|----------|----------|
| `host_name` | 인스턴스 관리번호 |
| `username` (패턴) | 사용자 ID |
| `/owner/repo/...` (URL) | 저장소 경로 |
| `_timestamp` | 이벤트 시각 |

## 판정 함수

```python
JUDGES = {
    "part4.unauthorized_access": judge_unauthorized_access,  # 41번
    "part4.permission_change": judge_permission_change,  # 42번 (점검 불가)
    "part4.off_hours_push": judge_off_hours_push,  # 43번
    "part4.force_push": judge_force_push,  # 44번 (점검 불가)
    "part4.push_burst": judge_push_burst,  # 45번
    "part4.repo_deletion": judge_repo_deletion,  # 46번 (점검 불가)
}
```
