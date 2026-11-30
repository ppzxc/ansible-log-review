# Semaphore 템플릿 설정

Semaphore에서 이 프로젝트를 돌리는 방법이다. 템플릿은 4종이다: 정기, 수시, 재발송, 서명본 등록. 모두 러너 localhost에서 돌고
호스트에는 접속하지 않는다. 공개 저장소라 값은 가명(`example.com`, RFC 5737 주소)만 적는다. 실제 값은 Semaphore Environment·OpenBao에 있다.

## 공통 설정

- **저장소**: 이 저장소(`site.yml`은 저장소 루트, 나머지는 `playbooks/`). 러너에는 `uv sync --all-groups`와
  `uv run ansible-galaxy collection install -r collections/requirements.yml -p collections`가 끝나 있어야 한다.
- **인벤토리**: Semaphore 인벤토리는 **static**이라 동적 인벤토리 스크립트를 쓰지 않는다. 호스트·장비 그룹(`log_review_hosts`,
  `log_review_fortigate`, `log_review_switches`, `docs/spec/inventory.md`)과 설정 변수를 **인벤토리 변수**에 넣고, 비밀과 실행마다 바뀌는 값은
  **Environment**(환경 변수와 Extra variables)로 넣는다.
- **인벤토리 변수(비밀 아님)**: `log_review_run_kind`(템플릿이 정함), `log_review_openbao`(`addr`·`namespace`), `log_review_s3`
  (`endpoint`·`bucket`·`region`), `log_review_mail`(`host`·`port`·`from`), `log_review_reference`(OpenBao를 안 쓸 때의 기준 목록),
  `log_review_legacy_signed`(전환기 전월 서명본, 아래).
- **Environment 비밀(환경 변수로만)**:

  | 환경 변수 | 쓰임 |
  |---|---|
  | `VAULT_ROLE_ID`, `VAULT_SECRET_ID` | OpenBao AppRole(`log_review_openbao` 블록에는 두지 않는다) |
  | `LOG_REVIEW_OPENOBSERVE_URL`, `LOG_REVIEW_OPENOBSERVE_ORG`, `LOG_REVIEW_OPENOBSERVE_USERNAME`, `LOG_REVIEW_OPENOBSERVE_PASSWORD` | OpenBao를 안 쓸 때 조회 전용 계정 |
  | `LOG_REVIEW_S3_ACCESS_KEY`, `LOG_REVIEW_S3_SECRET_KEY` | 보관 버킷 전용 키(Put·Get·List만) |
  | `LOG_REVIEW_SMTP_USERNAME`, `LOG_REVIEW_SMTP_PASSWORD` | 메일 |
  | `LOG_REVIEW_LEGACY_S3_ACCESS_KEY`, `LOG_REVIEW_LEGACY_S3_SECRET_KEY` | 전환기에 기존 Host Audit 보관소를 읽는 키(읽기만) |
  | `LOG_REVIEW_OUTPUT_ROOT` | 실행 디렉터리 상위 경로(절대 경로, 기본 `<저장소>/output`) |

- **OpenBao AppRole 정책**: 병행 기간에는 기존 Host Audit 계열 AppRole을 쓴다. 정책에는 `docs/spec/openbao.md` 표의 읽기 경로 외에 아래 둘이
  있어야 한다(OpenBao 모드에서 계정·주소를 자산 문서로 읽기 때문). 쓰기와 `list`는 필요 없다.
  - `secrets/data/assets/+/credentials/+`: 호스트의 관리 계정 이름(`username`만 쓴다)
  - `inventory/data/assets/+/endpoints`: 호스트·장비의 접속 주소(1부 6·7번 관리 호스트 주소)

  전용 AppRole은 infra-automation에서 Log Review를 지울 때 만든다.
- 모든 템플릿은 Survey가 없는 것(정기·수시)과 있는 것(재발송·서명본 등록)이 아래 표와 같다. 환경 변수를 Survey에 두지 않는다.

## 템플릿: 정기

| 항목 | 값 |
|---|---|
| 이름 | `Log Review — Monthly` |
| 플레이북 | `site.yml` |
| Extra variables | `{"log_review_run_kind": "scheduled"}` |
| 일정 | 매월 1일 11:00 KST. 스케줄 시간대가 `Asia/Seoul`이면 `0 11 1 * *`, UTC면 `0 2 1 * *` |
| Survey | 없음 |

- Host Audit 정기 실행(매월 1일 07:00 KST)과 겹치지 않게 두 시간 이상 띄웠다(`docs/spec/inventory.md`).
- 점검 기간은 실행 시작 시각이 속한 KST 달의 전월 한 달이다. 정기 실행만 포인터를 남기고 서명본을 받을 수 있다.
- 한 달에 정기 실행이 둘 이상 나오면 결재할 한 부(실행 ID)를 정해 비공개 노트에 적는다(런북).

## 템플릿: 수시

| 항목 | 값 |
|---|---|
| 이름 | `Log Review — On-demand` |
| 플레이북 | `site.yml` |
| Extra variables | `{"log_review_run_kind": "on_demand"}`(기본값이라 비워도 같다) |
| 일정 | 없음(수동) |
| Survey | 없음 |

시험용이다. 보고서와 메일은 만들지만 정기 실행 포인터가 없어 이 실행의 서명본은 등록할 수 없고 전월 서명본으로도 뽑히지 않는다.

## 템플릿: 재발송

| 항목 | 값 |
|---|---|
| 이름 | `Log Review — Resend` |
| 플레이북 | `playbooks/resend_report.yml` |
| Survey | `log_review_resend_run_id`(문자열, 필수, 형식 `lr-YYYYMMDDTHHMMSSZ`) |
| 일정 | 없음(수동) |

메일만 실패했을 때 쓴다. 보관본(`log_review_s3`가 있으면 버킷, 없으면 `LOG_REVIEW_OUTPUT_ROOT`)을 읽어 같은 메일을 다시 보내고 보고서는 다시
만들지 않는다. 보고서 SHA-256이 보관된 `run.json`과 같을 때만 보낸다. OpenObserve는 부르지 않는다. 필요한 블록·환경 변수는 정기 실행과 같다.

## 템플릿: 서명본 등록

| 항목 | 값 |
|---|---|
| 이름 | `Log Review — Register Signed` |
| 플레이북 | `playbooks/register_signed.yml` |
| Survey | `log_review_signed_run_id`(문자열, 필수), `log_review_signed_sha256`(16진수 64자, 필수) |
| 일정 | 없음(수동) |

- Semaphore는 실행 때 파일을 받지 못한다. 운영자가 러너의 접수 폴더(`log_review_signed_intake_dir`, 기본 `<LOG_REVIEW_OUTPUT_ROOT>/_signed_intake`)에
  `<실행 ID>.pdf`를 두고 `sha256sum <실행 ID>.pdf` 값을 Survey에 넣는다. 폴더는 러너 컨테이너 안에서 보이도록 바인드 마운트한다(사람 작업, 1회).
- 정기(`scheduled`) 실행의 서명본만 받는다. 수시 실행의 실행 ID는 거부한다. `log_review_s3` 블록(잠금 버킷)이 필요하다.
- **잘못 올리면 지울 수 없다**(3년 잠금, 키에 Delete 없음). 올리기 전 확인은 런북의 '서명본 등록' 절을 따른다.

## 전환기: 기존 Host Audit 서명본

이 저장소의 첫 정기 실행은 자기 포인터가 없다. 인벤토리 변수 `log_review_legacy_signed`가 있을 때만 기존 Host Audit 보관소의 직전 정기 실행
`signed/registration.json`을 GET 한 번으로 읽는다(목록은 읽지 않는다). 없으면 '기준 없음(첫 정기 실행)'이다. 자기 정기 실행 포인터가 하나라도 생기면
이 설정은 더 읽지 않으니 지워도 된다.

```yaml
log_review_legacy_signed:
  endpoint: https://s3.example.com   # 필수
  bucket: host-audit-example         # 필수
  run_id: ha-20261001T220000Z        # 필수, 직전 정기 실행(운영자가 지정)
  started_at: "2026-10-01T22:00:00Z" # 필수
  region: us-east-1                  # 선택
  validate_certs: true               # 선택
  ca_file: /etc/pki/ca.pem           # 선택
  timeout: 30                        # 선택
```

키는 `LOG_REVIEW_LEGACY_S3_ACCESS_KEY`·`LOG_REVIEW_LEGACY_S3_SECRET_KEY` 환경 변수로만 준다.

## 로컬·CI 메모

- molecule의 가짜 OpenObserve는 `127.0.0.1`의 고정 포트 18123을 쓴다. 병렬로 molecule을 돌리면 포트가 겹쳐 verify가 실패하니 한 번에 하나만 돌린다.
- 로컬 실행 디렉터리는 `<LOG_REVIEW_OUTPUT_ROOT>/<run_id>/`이고 S3 키는 `<YYYY-MM>/<run_id>/`다. 로컬 정기 실행 포인터는 `<LOG_REVIEW_OUTPUT_ROOT>/pointer/<run_id>.json`이다.
