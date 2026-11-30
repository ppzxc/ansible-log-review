# ppzxc.log_review.report

조회 결과를 판정해 모델(JSON)을 만들고 HTML·PDF 보고서로 그린다. 판정은 `plugins/module_utils/`가 하고
템플릿은 모델을 그리기만 한다. 항목 규칙: `docs/spec/*.md`.

## 입력(defaults)

| 변수 | 뜻 |
|---|---|
| `log_review_reference` | 기준 목록 문서(정상 출발지, 장비 관리자 계정 등) |
| `log_review_asset_addresses` | 자산 주소 목록 |
| `log_review_signoff_roles` | 결재란 역할 |
| `log_review_multi_source_window_seconds`, `_min_sources` | 다중 출발지 판정 기준 |
| `log_review_business_hours`, `log_review_holidays` | 업무시간·휴일 |
| `log_review_failure_threshold`, `_window_minutes` | 로그인 실패 판정 |
| `log_review_command_burst` | 명령 폭주 판정 |
| `log_review_device_parsing` | 장비 로그 해석 규칙 |
| `log_review_log_management` | 3부 보존 일수·시각 오차 기준 |
