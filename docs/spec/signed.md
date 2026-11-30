# 서명본 등록과 전월 서명본 확인 (signed 롤)

결재가 끝난 보고서의 서명 스캔본(PDF)을 정기 실행 ID와 SHA-256으로 등록하고, 다음 달 보고서가 전월 서명본 등록 여부를
3부 6번과 첫 장 한 줄에 적는다. 롤: `ppzxc.log_review.signed`. 엔진: `module_utils/signed.py`(표준 라이브러리만).
등록 플레이북은 `sign.yml`, 전월 확인은 `site.yml`의 보고서 앞 단계다. 둘 다 `log_review_s3` 블록(잠금 버킷)이 있어야 한다.

## 보관 위치

```
<YYYY-MM>/<run_id>/signed/log-review-<run_id>-signed.pdf   서명본 그대로(바이트를 바꾸지 않는다)
<YYYY-MM>/<run_id>/signed/registration.json                등록 기록 {schema_version, run_id, review_month, file_key, sha256, size, registered_at}
```

`registration.json`이 **등록 완료 표시**다. PDF를 올린 뒤에만 쓰고, 다음 달 보고서는 이것만 읽는다.

## 전월 서명본 확인(3부 6번, 첫 장 한 줄)

직전 정기 실행 = 이번 실행보다 먼저 시작한 정기(`scheduled`) 실행 중 가장 늦은 포인터(`pointer/<run_id>.json`). 수시(`on_demand`)
실행은 포인터가 없고, 있어도 고르지 않는다. 그 실행의 `signed/registration.json` 하나만 GET 한다.

| 상황 | 3부 6번 |
|---|---|
| 등록 기록 있음 | 자동 점검 이상 없음: `전월 서명본: 있음(<일시> KST · SHA-256 <해시>)` |
| 직전 실행은 있으나 기록 없음(404) | 자동 점검 확인 필요: `전월 서명본: 없음(...)` |
| 직전 정기 실행이 점검 월이 아님 | 확인 필요(있음이어도) |
| 첫 정기 실행(자기 포인터 없음), `log_review_legacy_signed` 있음 | 기존 Host Audit 보관소의 직전 정기 실행 기록을 **GET 한 번**만 읽어 위 표대로 |
| 첫 정기 실행, 설정 없음 | 점검 불가 `기준 없음(첫 정기 실행)` — "없음"이 아니다 |
| 포인터 목록·기록 조회 실패, 기록 형식 오류 | 조회 실패(사유) |
| S3 설정 없음 | 점검 불가(보관 비활성) |

`log_review_legacy_signed`(선택, 인벤토리 변수): `{endpoint, bucket, run_id, started_at, region, validate_certs, ca_file, timeout}`.
`run_id`·`started_at`은 기존 보관소의 직전 정기 실행이다(목록을 읽지 않으므로 키를 알려 준다). 키는 환경 변수
`LOG_REVIEW_LEGACY_S3_ACCESS_KEY`·`LOG_REVIEW_LEGACY_S3_SECRET_KEY`로만 받는다. 의도된 이탈 5(ADR-0001).

## 등록 플레이북

접수 폴더(`log_review_signed_intake_dir`, 기본 `<출력 루트>/_signed_intake`)에 `<run_id>.pdf`를 두고 실행 ID
(`log_review_signed_run_id`)와 SHA-256(`log_review_signed_sha256`)만 넘긴다. 순서: 입력 형식 → 파일(일반 파일·크기 상한
`log_review_signed_max_bytes`·`%PDF-` 머리·해시 일치) → 보관소(정기 실행 포인터, 그 실행의 보고서, 등록 기록 없음) → 업로드(PDF → 기록)
→ 접수 파일 삭제. **하나라도 어긋나면 아무것도 올리지 않고 멈춘다**(잠금 버킷이라 지울 수 없다). 같은 PDF가 이미 올라가 있으면
(HEAD의 ETag·크기) 다시 올리지 않고 기록만 쓴다. 수시 실행은 포인터가 없어 거부된다.

## 규칙·태스크

| ID | 내용 | 검증 |
|---|---|---|
| `SGN-001` | 전월 서명본: 있음·없음·조회 실패·형식 오류·보관 비활성·점검 월 아님을 가르고, 수시·이후 실행은 고르지 않는다 | `tests/unit/test_signed.py` |
| `SGN-002` | 첫 정기 실행은 "기준 없음(첫 정기 실행)"이고 legacy 기록이 있으면 같은 판정을 쓴다 | `tests/unit/test_signed.py` |
| `SGN-003` | 등록 입력(실행 ID·SHA-256·접수 폴더)이 틀리면 아무것도 읽기 전에 멈춘다 | `tests/unit/test_signed.py` |
| `SGN-004` | 접수 파일: 없음·링크·비정규·빈 파일·크기 초과·해시 불일치·PDF 아님은 거부한다 | `tests/unit/test_signed.py` |
| `SGN-005` | 보관소: 정기 실행 포인터 없음·수시·보고서 없음·이미 등록됨은 거부한다 | `tests/unit/test_signed.py` |
| `SGN-006` | 등록 기록은 검증한 해시·크기·일시를 담고 다음 달 확인이 그대로 읽는다 | `tests/unit/test_signed.py` |
| `SGN-007` | 같은 바이트가 확실히 이미 있을 때만 PDF 업로드를 건너뛴다 | `tests/unit/test_signed.py` |
