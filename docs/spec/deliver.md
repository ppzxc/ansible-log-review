# 전달과 미룬 실패 판정 (deliver 롤)

실행의 마지막 단계다. 실행 요약을 쓰고, S3 보관([storage.md](storage.md)), 정기 실행 포인터, 별도 메일([mail.md](mail.md)),
보존 일수 정리를 한다. 설정 블록(`log_review_s3`, `log_review_mail`)이 있을 때만 그 백엔드를 쓴다. 설정이 있는 백엔드의
실패는 **다른 단계를 모두 마친 뒤 마지막에** 실행을 실패로 끝낸다. check 모드는 아무것도 하지 않는다.
롤: `ppzxc.log_review.deliver`. 태스크 파일: `roles/deliver/tasks/main.yml`. 엔진: `module_utils/deferred.py`, `summary.py`.

## 실행 디렉터리

```
<log_review_output_root>/<run_id>/
├── log-review-<run_id>.html     A4 보고서(보고서를 만들지 못한 실행에는 없다)
├── run.json                     실행 요약: 실행 ID·구분·기간·항목 상태 집계·보고서 SHA-256·state(ok | report_failed)
└── failed.json                  실패한 실행에만: 미룬 실패 목록. 보존 정리가 이 디렉터리를 지우지 않는다
<log_review_output_root>/pointer/<run_id>.json   S3 설정이 없을 때의 정기 실행 포인터(storage.md)
```

로컬 실행 디렉터리는 `<root>/<run_id>/`다(월 디렉터리를 두지 않는다 — vulnerability와 같다). `<YYYY-MM>/<run_id>/` 배치는
S3 키에서 쓴다([storage.md](storage.md)).

## 미룬 실패(deferred failure)

- 백엔드 단계는 `assert`·`fail`을 쓰지 않는다. 외부 요청은 `failed_when: false`로 결과만 받는다.
- 실패하면 사유를 localhost 사실 `log_review_deferred_failures`(`[{stage, reason}]`)에 더한다
  (필터 `ppzxc.log_review.log_review_defer_failure(stage, reason)`). 단계 이름은 `report`, `s3`, `mail`이다.
- `reason`에는 시크릿·주소를 넣지 않는다(파일 이름, 설정 키·환경 변수 이름, 상태 코드, 태스크 이름만).
- `log_review_deferred_failures`를 `-e`로 주지 않는다(extra vars가 `set_fact`보다 우선이라 실패가 사라진다).
- 목록이 비어 있지 않으면 `failed.json`을 쓰고(`DLV-003`), 마지막 `DLV-001`이 목록 전체를 한 번에 보여 주며 실행을 실패로 끝낸다.

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `DLV-001` | `Fail the run when a configured backend failed` | 러너 | `ansible.builtin.assert`, 마지막 태스크, 조건 없음 |
| `DLV-002` | `Record the run summary in the run directory` | 러너 | `run.json`(0600), `no_log`, S3 업로드보다 앞 |
| `DLV-003` | `Mark the directory of a failed run so cleanup never removes it` | 러너 | 미룬 실패가 있을 때만 `failed.json` |
| `DLV-009` | `Find the report file of this run` | 러너 | `stat` SHA-256, 보고서를 못 만든 실행은 건너뜀 |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `DLV-004` | S3·메일 블록이 모두 없으면 로컬에만 보관하고 성공으로 끝난다(설정 없는 백엔드는 실패로 치지 않는다) | `tests/integration/test_deliver.py` |
| `DLV-005` | 설정 있는 백엔드(S3·메일)가 실패하면 보고서는 로컬에 남고 다른 단계를 마친 뒤 실행이 실패로 끝난다 | `tests/integration/test_deliver.py` |
| `DLV-006` | OpenObserve 조회 실패가 있어도 메일은 나간다(조회 실패는 그 항목의 상태일 뿐이다) | `tests/integration/test_deliver.py` |
| `DLV-007` | S3 키·SMTP 비밀번호는 환경 변수로만 받고 그것을 다루는 태스크는 모두 `no_log`다 | `tests/unit/test_deliver_invariants.py` |
| `DLV-008` | 미룬 실패는 입력을 바꾸지 않고 쌓이며 메시지가 실행 디렉터리를 가리킨다 | `tests/unit/test_deliver_engine.py` |
