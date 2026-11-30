# 별도 메일과 재발송 (deliver 롤)

`log_review_mail` 블록이 있으면 메일 **한 통에 보고서 한 부**를 첨부해 보낸다(의도된 이탈 2, ADR-0001 — Host Audit 메일의 세 번째
첨부가 아니다). 블록이 없으면 건너뛰고 실패로 치지 않는다. 발송 실패는 멈추지 않고 미룬 실패(`stage: mail`)로 남고
`DLV-001`이 마지막에 실행을 실패로 끝낸다. 보고서는 로컬 실행 디렉터리에 그대로 남는다.
롤: `ppzxc.log_review.deliver`. 태스크 파일: `roles/deliver/tasks/mail.yml`, `resend.yml`. 판단 코드: `module_utils/mail.py`, `summary.py`.
발송 모듈: `community.general.mail`(`collections/requirements.yml`).

## 입력

| 키 (`log_review_mail.<키>`) | 기본값 | 뜻 |
|---|---|---|
| `host` | (필수) | SMTP 서버 |
| `port` / `secure` | `587` / `starttls` | `secure`: `never` \| `starttls` \| `always` \| `try` |
| `from` | (필수) | 보내는 주소 1개 (`from_name` 선택) |
| `to` | (OpenBao 값) | 받는 주소 목록 또는 쉼표·공백으로 나눈 문자열. 대소문자 무시 중복 제거 |
| `username` / `timeout` / `ehlohost` | 환경 변수 / `30` / 없음 | 선택 |

| 환경 변수 | 뜻 |
|---|---|
| `LOG_REVIEW_SMTP_PASSWORD` | SMTP 비밀번호. **환경 변수로만** 받는다. 블록에 `password`가 있으면 보내지 않고 실행을 실패로 끝낸다 |
| `LOG_REVIEW_SMTP_USERNAME` | 블록에 `username`이 없을 때 쓰는 사용자 이름 |

- 받는 사람은 블록의 `to`, 없으면 OpenBao 모드가 읽은 `log_review_mail_recipients`(점검자·결재자)다. 그 밖의 주소는 쓰지 않는다.
- 수신자마다 한 번씩 보낸다(서로의 주소를 보지 않고, 일부 거부는 실패다). check 모드에서는 보내지 않는다.
- 보고서 모델·렌더링이 실패하면 **첨부 없이** 실패 사유(실패한 태스크 이름)를 담은 메일이 가고, 실행은 실패로 끝나며 실행 디렉터리가 남는다.
  조회 실패는 메일을 막지 않는다.

## 본문

`roles/deliver/templates/mail_body.html.j2`(`<table>`과 `style=""`만). 보고서 첫 장처럼 **대시보드 한 장(A4 한 장 분량)**이다:
머리(정기·수시, 점검 기간, 실행 ID), 조회 실패 유무 띠, 상태 카드 5개(자동 점검·일부 자동·사람 대조·점검 불가·조회 실패 건수),
확인 필요 항목(번호·이름, 상한 이후는 "외 N건"), 3부 로그 관리 상태, 점검하지 못한 1부 번호, 보고서 파일 이름과 SHA-256, 원본 보관 위치.
항목 요약문은 계정·출발지가 들어갈 수 있어 싣지 않는다(첨부 보고서에 있다). 대시보드 값은 실행 요약(`run.json`)의 `dashboard`에서 오며,
대시보드 도입 전 보관본을 재발송하면 빈 대시보드(카드만)로 나간다. 제목은
`[로그 점검] <정기|수시> Log Review Report <기간> — 조회 실패 <건수>`(작성 실패면 `작성 실패`).
헤더: `X-Log-Review-Run-Id`, `X-Log-Review-SHA256`. 첨부 SHA-256은 보관본(`run.json`의 기록)과 같다.

## 재발송

`playbooks/resend_report.yml` 플레이북(`-e log_review_resend_run_id=lr-...`)이 보고서를 **다시 만들지 않고** 보관본의 `run.json`과 보고서를 읽는다
(S3 설정이 있으면 버킷의 `<YYYY-MM>/<run_id>/`, 없으면 로컬 출력 루트의 `<run_id>/`). 보고서 SHA-256이 `run.json`의 기록과 같고 보고서를
만든 실행일 때만 처음과 같은 메일을 보낸다. OpenObserve는 부르지 않고 보관본과 새 실행 디렉터리를 만들지 않는다.

## 개인정보와 로그

주소는 개인정보다. 설정·주소를 만지는 태스크는 `no_log`이고, 미룬 실패 사유의 주소처럼 생긴 토큰과 SMTP 서버 이름은 `<수신자>`로 가린다.
알려진 한계: `community.general.mail`의 STARTTLS는 서버 인증서를 검증하지 않는다.

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `MAI-001` | `Resolve the mail settings from the log_review_mail block and the OpenBao recipients` | 러너 | `no_log`, 문제는 키 이름·건수만 |
| `MAI-002` | `Build the mail document from the run summary` | 러너 | `log_review_mail_document`(재발송과 같은 문서) |
| `MAI-003` | `Send the summary and the report to each recipient` | 러너 | `community.general.mail`, 수신자별 loop, `no_log`, `failed_when: false` |
| `MAI-004` | `Judge the mail outcome without any address and defer a failure to the end of the run` | 러너 | `no_log`, `defer_failure('mail', …)` |
| `MAI-005` | `Show the mail outcome (counts only)` | 러너 | 주소 없음 |
| `RSD-001` | `Assert the resend input is a run ID and the mail is configured` | 러너 | `resend.yml` |
| `RSD-002` | `Locate the archived run` | 러너 | S3 설정이 있으면 임시 디렉터리 |
| `RSD-003` | `Get the archived summary and report from the bucket` | 러너 | `uri` GET, `no_log` |
| `RSD-004` | `Find the archived summary and report` | 러너 | `stat` SHA-256 |
| `RSD-005` | `Assert the archived report exists and matches its recorded SHA-256` | 러너 | 다르면 보내지 않음 |
| `RSD-006` | `Fail the resend when the mail failed` | 러너 | |
| `RSD-007` | `Remove the temporary directory of the downloaded files` | 러너 | `always` |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `MAI-006` | 메일 본문에 실행 ID·기간·SHA-256·항목 상태 집계가 있고 첨부 SHA-256이 보관본과 같다 | `tests/integration/test_deliver.py` |
| `MAI-007` | 블록에 `to`가 없으면 OpenBao 모드의 받는 사람(`log_review_mail_recipients`)으로 보낸다 | `tests/integration/test_deliver.py` |
| `MAI-008` | 보고서 작성이 실패하면 첨부 없는 실패 사유 메일이 가고 실행은 실패로 끝나며 실행 디렉터리가 남는다 | `tests/integration/test_deliver.py` |
| `MAI-009` | 메일 문서는 실행 ID·기간·SHA-256·상태 집계를 담고 받는 사람 주소를 담지 않으며 같은 요약이면 같은 문서다 | `tests/unit/test_deliver_engine.py` |
| `MAI-010` | 보고서가 없는 요약의 메일 문서는 첨부가 없고 사유를 담는다 | `tests/unit/test_deliver_engine.py` |
| `MAI-011` | 재발송은 보관된 보고서의 SHA-256이 요약의 기록과 같을 때만 보낸다 | `tests/unit/test_deliver_engine.py` |
| `MAI-012` | 메일 설정은 블록의 받는 사람을 쓰고 블록의 비밀번호는 문제로 본다 | `tests/unit/test_deliver_engine.py` |
| `MAI-013` | 일부 수신자 실패도 실패이고 오류 문구에 주소가 없다 | `tests/unit/test_deliver_engine.py` |
| `MAI-014` | 메일 문서의 대시보드는 확인 필요 항목의 번호·이름(상한까지, 나머지는 건수), 3부 상태, 점검하지 못한 1부 번호만 담고 항목 요약문은 담지 않는다. 대시보드 없는 보관본도 빈 대시보드로 같은 메일을 만든다 | `tests/unit/test_deliver_engine.py` |
| `MAI-015` | 메일 본문은 표와 인라인 style만 쓰고 상태 카드·확인 필요 항목·3부 상태를 보이며 가장 나쁜 경우에도 A4 한 장에 들어간다(weasyprint가 있을 때) | `tests/unit/test_mail_body.py` |
