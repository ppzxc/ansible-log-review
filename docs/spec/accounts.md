# 1부 1~5번 계정·시간 항목

서버 sshd·sudo·su·auditd 기록(`security_logs`)으로 1~5번을 판정한다. 호스트에는 접속하지 않고 OpenObserve 집계 조회만 쓴다.
판정은 `plugins/module_utils/accounts.py`(순수 Python)에 있고 report 롤이 입력을 모아 넘긴다. 조회 이름은 `accounts_*`다.

| 번호 | 항목 | 상태 |
|---|---|---|
| 1 | 등록 계정 밖 계정의 로그인 성공 | 자동 점검. 등록 계정을 모르는 호스트가 있으면 일부 자동(사유) |
| 2 | 같은 계정·호스트의 연속 로그인 실패 | 자동 점검 |
| 3 | 업무시간 외(야간·주말·휴일) 로그인 | 자동 점검. 그 해 휴일 목록이 없으면 일부 자동 |
| 4 | 업무시간 외 sudo·su·계정·권한 변경 | 자동 점검. 그 해 휴일 목록이 없으면 일부 자동 |
| 5 | 휴직자·휴가자 접속 | 사람 대조(계정별 접속일·호스트 표만 낸다) |

## 입력

| 입력 | 인벤토리·환경 | OpenBao 모드 |
|---|---|---|
| 호스트별 등록 계정 이름 | 호스트 변수 `accounts`(이름 또는 `{name, state}`), `admin_users`, `bootstrap_account`. 변수가 없으면 선언 없음 | Asset 문서 `inventory/assets/<호스트>`의 `access.admin_credentials`·`bootstrap_credential`이 가리키는 Credential `secrets/assets/<호스트>/credentials/<이름>`의 `username`만(이름만, 비밀은 버린다) |
| 에이전트만 설치된 호스트 | 그룹 `log_review_agents_only` + 기준 목록 문서 `host_accounts` | 같음(기준 목록 문서 `inventory/config/log_review`) |
| 업무시간·임곗값 | `log_review_business_hours`(기본 8~20시), `log_review_failure_threshold`(5), `log_review_failure_window_minutes`(10) | 인벤토리 변수 |
| 휴일 | `log_review_holidays`(`{"2026": ["2026-10-09"]}`, 기본 비어 있음) | 기준 목록 문서 `holidays`(변수보다 우선) |
| 개인정보처리시스템 | 기준 목록 문서 `personal_info_systems` | 같음 |

휴일 실제 값은 저장소에 없다. 선언이 없는 호스트(`accounts` 변수·Asset 문서·`host_accounts`가 모두 없음)를 "root만 허용"으로 읽지 않는다.

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `ACC-001` | 1번은 호스트별 등록 계정·초기 접속 계정·root 밖 계정의 로그인 성공을 확인 필요로 낸다 | `tests/unit/test_accounts.py` |
| `ACC-002` | 에이전트만 설치된 호스트의 허용 계정은 기준 목록 문서의 호스트별 목록이다 | `tests/unit/test_accounts.py` |
| `ACC-003` | 등록 계정을 모르는 호스트가 있으면 1번은 `일부 자동(등록 계정 미선언: 호스트)`이고 root만 허용으로 판정하지 않는다 | `tests/unit/test_accounts.py`, `tests/unit/test_accounts_golden.py` |
| `ACC-004` | 2번은 같은 계정·호스트가 창(분) 안에 임곗값 이상 실패하면 확인 필요다 | `tests/unit/test_accounts_time.py` |
| `ACC-005` | 3번은 평일 업무시간(정시, 끝 미포함) 밖·주말·휴일 로그인을 낸다 | `tests/unit/test_accounts_time.py` |
| `ACC-006` | 그 해 휴일 목록이 없으면 '공휴일 목록 없음'을 기준에 적고 일부 자동이다(빈 목록은 목록이다) | `tests/unit/test_accounts_time.py` |
| `ACC-007` | 4번은 업무시간 외 sudo·su·계정 변경을 내고 자동화 도구 실행만 있는 행은 확인 필요로 세지 않는다 | `tests/unit/test_accounts_time.py` |
| `ACC-008` | 업무시간·휴일·임곗값은 설정에서 오고 판정 기준 문구에 그 값이 항목마다 찍힌다 | `tests/unit/test_accounts_time.py` |
| `ACC-009` | 개인정보처리시스템 호스트는 결과 행마다 표시되고 목록이 없으면 미지정이다 | `tests/unit/test_accounts.py` |
| `ACC-010` | 5번은 사람 대조이고 계정별 접속일·호스트 표가 나온다. golden과 같은 상태다 | `tests/unit/test_accounts_time.py`, `tests/unit/test_accounts_golden.py` |
| `ACC-011` | 등록 계정은 인벤토리 변수와 기준 목록 문서에서 읽는다 | `tests/integration/test_accounts.py` |
| `ACC-012` | 휴일·호스트별 허용 계정은 인벤토리 변수나 기준 목록 문서(스키마 검사)에서 오고 휴일 실제 값은 저장소에 없다 | `tests/unit/test_openbao_settings.py`, `tests/integration/test_accounts.py` |
| `ACC-014` | 수집 공백 호스트가 있거나 공백을 확인하지 못하면 1~4번은 이상 없음이 아니라 일부 자동·확인 필요다 | `tests/unit/test_accounts.py` |
| `ACC-013` | OpenBao 모드에서는 Asset 문서·Credential의 계정 이름만 읽고, Credential을 읽지 못하면 실패한다 | `tests/unit/test_openbao_settings.py`, `tests/integration/test_accounts.py` |
