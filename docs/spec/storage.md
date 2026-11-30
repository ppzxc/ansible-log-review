# S3(RustFS) 보관과 정기 실행 포인터 (deliver 롤)

`log_review_s3` 블록이 있으면 실행 디렉터리(보고서·`run.json`)를 S3(RustFS) 잠금 버킷에 그대로 올린다. 블록이 없으면 건너뛰고
실패로 치지 않는다. 롤: `ppzxc.log_review.deliver`. 태스크 파일: `roles/deliver/tasks/s3.yml`, `pointer.yml`.
판정·서명 코드: `plugins/module_utils/s3.py`(AWS Signature V4, 경로 방식, 표준 라이브러리만 — boto3·aws-cli 없음). 네트워크는 `ansible.builtin.uri`.

## 입력

인증 값은 **환경 변수로만** 받는다. 키를 만지는 태스크는 모두 `no_log: true`다.

| 입력 | 기본값 | 뜻 |
|---|---|---|
| `log_review_s3.endpoint` | (필수) | `http://` 또는 `https://` 주소(경로 방식) |
| `log_review_s3.bucket` | (필수) | 버킷 이름(3년 보존 잠금은 버킷 설정, 이름은 설정) |
| `log_review_s3.region` | `us-east-1` | 서명 리전 |
| `log_review_s3.validate_certs` / `ca_file` / `timeout` | `true` / 없음 / `30` | TLS 검증, 사설 CA, 요청당 초 |
| `LOG_REVIEW_S3_ACCESS_KEY` / `LOG_REVIEW_S3_SECRET_KEY` | (필수, 환경 변수) | 전용 키(Put·Get·List만) |

## 버킷 키 배치

```
<YYYY-MM>/<run_id>/       실행 디렉터리 전체: log-review-<run_id>.html, run.json
pointer/<run_id>.json     정기 실행 포인터 {schema_version, run_id, run_kind, started_at, prefix}
```

- `<YYYY-MM>`은 실행 시작 시각을 보고서 시간대(`log_review_timezone`)로 바꾼 달이다(UTC로는 10월 말이어도 KST 11월 1일이면 11월).
- **포인터**는 정기(`scheduled`) 실행이 모든 파일을 200으로 올린 뒤에만, 보고서를 만든 실행에만 올린다(반쯤 올라간 실행이
  직전 정기 실행이 되지 않게). 수시(`on_demand`) 실행은 포인터가 없다.
- S3 설정이 없으면 포인터는 로컬 출력 루트의 `pointer/<run_id>.json`이다(`prefix`는 `<run_id>/`). 이 이름은 `lr-`로 시작하지 않아
  보존 정리가 건드리지 않는다.
- 서명 시각은 벽시계(`now(utc=true)`)다. 고정한 `log_review_now`로 서명하면 실제 S3가 시각 차이로 거부한다.

## 실패 처리

업로드는 실행을 멈추지 않는다. 문제는 미룬 실패(`stage: s3`)로 더하고 `DLV-001`이 마지막에 실행을 실패로 끝낸다. 로컬 실행
디렉터리는 어느 경우든 그대로 남는다.

| 상황 | 결과 |
|---|---|
| 블록 없음 / check 모드 | 건너뜀, 실패 아님 |
| 키 환경 변수·endpoint·bucket 누락 | 업로드하지 않음, 실행 끝에 실패(사유는 이름만) |
| 일부 파일 업로드 실패 | 나머지는 올림, 포인터 없음, 실행 끝에 실패(실패한 파일 이름) |
| 정기 실행의 포인터 업로드 실패 | 실행 끝에 실패 |

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `STO-001` | `Resolve the S3 target from the config block and the environment` | 러너 | `no_log`, 키는 환경 변수 |
| `STO-002` | `Find every file of this run to keep` | 러너 | 입력 문제가 있으면 건너뜀 |
| `STO-003` | `Compute the SHA-256 of every file to keep` | 러너 | `log_review_s3_plan` |
| `STO-004` | `Upload this run to the S3 bucket` | 러너 | `uri` PUT, `failed_when: false`, `no_log` |
| `STO-005` | `Upload the pointer of a scheduled run after every file was kept` | 러너 | 정기 실행 + 보고서 있음 + 전부 200일 때만 |
| `STO-006` | `Record the S3 result and defer a failure to the end of the run` | 러너 | `log_review_s3_result`, 미룬 실패 |
| `STO-007` | `Write the local pointer of a scheduled run` | 러너 | S3 설정이 없는 정기 실행만 |
| `STO-011` | `Create the local pointer directory` | 러너 | `pointer/` |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `STO-008` | 정기(`scheduled`) 실행만 정기 실행 포인터에 오르고 수시(`on_demand`)는 오르지 않는다(로컬·S3 모두) | `tests/integration/test_deliver.py` |
| `STO-009` | 버킷 prefix는 `<YYYY-MM>/<run_id>/`(보고서 시간대의 달)이고 계획은 실행 디렉터리의 모든 파일을 담는다 | `tests/unit/test_deliver_engine.py` |
| `STO-010` | 포인터는 `pointer/<run_id>.json`이고 대상 문제는 환경 변수 이름만 말한다(키·주소 값 없음) | `tests/unit/test_deliver_engine.py` |
