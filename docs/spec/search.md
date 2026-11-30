# OpenObserve 조회 (search 롤)

엔진이 만든 조회를 `POST /api/<org>/_search`로 그대로 보내고 응답을 그대로 넘긴다. 호스트에는 접속하지 않는다.
롤: `ppzxc.log_review.search`. 오픈소스 OpenObserve는 서버가 조회 전용을 강제하지 못하므로 이 프로젝트가 그 경로만 부른다.

## 입력

| 변수·환경 변수 | 뜻 |
|---|---|
| `LOG_REVIEW_OPENOBSERVE_URL`, `log_review_openobserve.url` | OpenObserve 주소 |
| `LOG_REVIEW_OPENOBSERVE_ORG`, `log_review_openobserve.org` | 조직 이름(기본 `default`) |
| `LOG_REVIEW_OPENOBSERVE_USERNAME`, `LOG_REVIEW_OPENOBSERVE_PASSWORD` | 조회 전용 계정(환경 변수로만) |
| `log_review_openobserve.ca_file`, `log_review_validate_certs`, `log_review_search_timeout` | TLS·시간 초과 |

주소·계정이 없으면 부르지 않고 모든 조회가 `OpenObserve 주소·조회 계정 미설정` 사유로 실패한다(보고서는 나온다).
check 모드에서는 조회하지 않는다.

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `SRC-001` | `Search OpenObserve for the review period (POST _search only)` | 러너 | `no_log`, 실패는 값으로 받음 |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `SRC-002` | OpenObserve를 부르는 태스크는 `POST /api/<org>/_search` 하나뿐이다 | `tests/unit/test_invariants.py` |
