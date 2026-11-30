# ppzxc.log_review.search

OpenObserve에 `POST /api/<org>/_search`만 보내 점검 기간의 조회 결과를 모은다. 호스트에는 접속하지 않는다.
쿼리와 정규화는 `plugins/module_utils/`의 순수 Python이 맡고, 이 롤은 호출만 한다.

## 입력(defaults)

| 변수 | 뜻 |
|---|---|
| `log_review_openobserve` | 주소(`url`)·조직(`org`). 비밀 아님 |
| `log_review_openobserve_url` / `_org` | 위 블록을 풀어 쓴 값 |
| `log_review_openobserve_username` / `_password` | 환경 변수 `LOG_REVIEW_OPENOBSERVE_*`에서만 읽는다 |
| `log_review_search_timeout` | 조회 제한 시간(초) |
| `log_review_validate_certs` | TLS 인증서 검증 여부 |

조회 결과와 자격증명을 다루는 태스크는 모두 `no_log: true`.
