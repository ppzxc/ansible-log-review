# 인벤토리와 롤 분할 (설계 결정)

## 인벤토리 그룹 이름

수집 대상 호스트·장비 목록은 인벤토리 그룹에서 나온다. 새 호스트를 그룹에 넣으면 다음 달부터 수집 공백 판정에 들어간다.

| 그룹 | 뜻 |
|---|---|
| `log_review_hosts` | OpenObserve에 로그를 보내는 서버(수집 대상 호스트). 호스트 이름이 로그의 `host_name`과 같다 |
| `log_review_fortigate` | FortiGate 방화벽 장비 |
| `log_review_switches` | syslog를 보내는 스위치 장비 |
| `log_review_forgejo` | Forgejo(Git 서버) 인스턴스. 호스트 이름이 `app_logs`의 `host_name`과 같다 |

호스트의 접속 주소는 인벤토리 변수 `ansible_host`(또는 `ip`)에서 읽어 관리 호스트 주소로 쓴다. 호스트에는 접속하지 않는다.
설정은 인벤토리 변수와 Environment로 넣는다(Semaphore 인벤토리는 static이다): `log_review_run_kind`, `log_review_signoff_roles`,
`log_review_reference`(정상 접속 위치 등 기준 목록 문서), `log_review_log_management`(3부 보존 일수·시각 오차 기준, 기본값 있음, `status.md`), `log_review_openobserve`(주소·조직, 비밀 아님).

## 롤 분할

| 롤 | 책임 | 상태 |
|---|---|---|
| `prepare` | 실행 구분·시작 시각·실행 ID·점검 기간·조회 목록·실행 디렉터리 | 구현됨 |
| `search` | OpenObserve `POST _search` 조회 | 구현됨 |
| `report` | 보고서 모델과 A4 HTML | 구현됨 |
| `deliver` | 로컬·S3 보관, 정기 실행 포인터, 메일, 재발송 | 구현됨 |
| `signed` | 서명본 등록과 전월 서명본 확인 | 구현됨 |

## 정기 실행 시각

매월 1일 **11:00 KST**에 Semaphore 정기 실행(`log_review_run_kind=scheduled`)을 건다. Host Audit 정기 실행은 1일 07:00 KST(Semaphore
스케줄 시간대가 UTC면 09:00 KST)이고 Configuration Drift 하위 실행이 오래 걸릴 수 있어(기본 시간 초과 3600초) 두 시간 이상 띄운다.
Cron은 스케줄 시간대가 `Asia/Seoul`이면 `0 11 1 * *`, UTC면 `0 2 1 * *`(같은 날 11:00 KST)이다.
Semaphore 템플릿 설정은 `docs/semaphore-setup.md`에 있다.
