# ppzxc.log_review.deliver

`log_review_s3`·`log_review_mail` 블록이 있을 때만 보고서를 S3에 보관하고, 정기 실행 포인터를 갱신하고,
메일을 보내고, 보존 일수가 지난 실행을 정리한다. `resend.yml` 태스크 파일은 보관본으로 같은 메일을 다시 보낸다
(`playbooks/resend_report.yml`). 규칙: `docs/spec/deliver.md`, `storage.md`, `mail.md`, `retention.md`.

## 입력(defaults)

| 변수 | 뜻 |
|---|---|
| `log_review_output_root`, `log_review_timezone` | prepare 롤과 같은 값 |
| `log_review_output_retention_days` | 보존 일수 |

키·비밀번호는 환경 변수 `LOG_REVIEW_S3_ACCESS_KEY`·`LOG_REVIEW_S3_SECRET_KEY`·`LOG_REVIEW_SMTP_PASSWORD`로만 받는다.
