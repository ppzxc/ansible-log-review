# ppzxc.log_review.signed

결재가 끝난 서명 스캔본(PDF)을 등록하고(`register.yml`), 다음 달 보고서가 전월 서명본 여부를 적도록 확인한다(`main.yml`).
둘 다 `log_review_s3` 블록(잠금 버킷)이 있어야 한다. 규칙: `docs/spec/signed.md`. 등록 진입점은 `playbooks/register_signed.yml`.

## 입력(defaults)

| 변수 | 뜻 |
|---|---|
| `log_review_signed_intake_dir` | 접수 폴더. 기본 `<출력 루트>/_signed_intake` |
| `log_review_signed_max_bytes` | 서명본 최대 크기 |
| `log_review_output_root`, `log_review_timezone` | prepare 롤과 같은 값 |

등록 입력(`-e`): `log_review_signed_run_id`, `log_review_signed_sha256`. 검증이 모두 통과해야만 올린다(버킷 잠금으로 지울 수 없다).
