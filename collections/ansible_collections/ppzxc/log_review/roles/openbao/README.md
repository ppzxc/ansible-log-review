# ppzxc.log_review.openbao

`log_review_openbao` 블록이 있을 때만 OpenBao(KV v2)에서 설정을 읽어 실행 중 팩트로 둔다. 블록이 없으면 아무것도 하지 않는다.
읽기 전용이며 호스트에는 접속하지 않는다. 자세한 규칙: `docs/spec/openbao.md`.

## 입력

- `log_review_openbao`: 주소·마운트·AppRole 경로(비밀 아님). 자격증명은 환경 변수로만 받는다.
- 인벤토리 `log_review_hosts` 그룹: 자산별 `endpoints`·`credentials` 문서를 읽을 대상.

## 결과(팩트)

`log_review_openobserve`, `log_review_openobserve_username`·`_password`, `log_review_reference`, 메일 수신자, 계정 이름 등.
자격증명을 다루는 태스크는 모두 `no_log: true`.
