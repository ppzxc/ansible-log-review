# 보고서 모델과 렌더링 (report 롤)

조회 응답으로 모델을 만들고 A4 HTML 한 부를 쓴다. 판정은 모두 엔진(`plugins/module_utils/`)에 있고 템플릿은 모델을 그리기만 한다.
롤: `ppzxc.log_review.report`. 템플릿: `roles/report/templates/report.html.j2`.

## 구성

머리 → **첫 장(대시보드 + 3단 서명란, A4 한 장)** → 판정 기준 모음 → 1부 로그 검토 19개 → 2부 보안시스템 정책 적정성 9개 →
3부 로그 관리 상태 6개 → 각주. 마지막 쪽 결재란은 없다.
서명란 직책은 `log_review_signoff_roles`(기본 점검자 → 정보보호관리자 → 정보보호책임자(CISO))이고 성명·서명·일자는 빈 칸이다.
값은 비어 있지 않은 문자열 1~3개의 목록이어야 하고 아니면 모델 작성이 실패한다(`log_review_signoff_roles는 ...`). 첫 장 아래 안내문의 서명 순서도 이 목록에서 만든다.
**첫 장 상한**: A4 한 장을 넘지 않도록 '확인이 필요한 항목' 표는 최대 5건(`ATTENTION_ROWS`), 요약은 80자(`SUMMARY_CHARS`)까지만 그리고 나머지는 `외 N건은 본문을 본다`로 줄인다(항목 본문에는 전부 있다). 상한은 weasyprint로 가장 나쁜 경우(9건·100자 요약·3부 6행·서명 3칸)를 재서 정했다: 8건·100자는 서명란이 2쪽으로 밀렸다. 쪽 나눔 시험은 weasyprint가 있을 때만 돈다(`uv run --with weasyprint pytest tests/unit/test_first_page.py`, CI 필수 의존 아님).
항목 상태는 자동 점검, 일부 자동, 사람 대조, 점검 불가(사유), 조회 실패(사유) 다섯 가지다.
판정 함수가 없는 항목은 `점검 불가(미구현)`이다(3부 1~5번은 `status.md`, 3부 6번 전월 서명본은 `signed.md`). 첫 장 3부 표 아래에 전월 서명본 한 줄이 있다.

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `RPT-001` | `Build the Log Review Report model` | 러너 | `no_log` |
| `RPT-002` | `Render the Log Review Report A4 HTML` | 러너 | `no_log`, 모드 `0600` |
| `RPT-012` | `Record the report failure and defer it to the end of the run` | 러너 | 모델·렌더 실패의 `rescue`: 사유(태스크 이름)를 남기고 실패를 미룬다([deliver.md](deliver.md)) |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `RPT-003` | check 모드에서는 보고서를 만들지 않는다 | `tests/integration/test_playbook.py` |
| `RPT-004` | 조회가 실패해도(거절·연결 불가·계정 없음) 그 항목만 조회 실패이고 보고서는 나온다 | `tests/integration/test_playbook.py` |
| `RPT-005` | 자격증명·조회 결과를 다루는 태스크는 모두 `no_log`이고 자격증명은 환경 변수로만 받는다 | `tests/unit/test_invariants.py` |
| `RPT-006` | 사람 칸(최종 판정·점검자 소견·조치 내역)과 서명란은 항상 비어 있다 | `tests/unit/test_first_page.py` |
| `RPT-007` | 첫 장에 대시보드와 서명란이 같이 있고 마지막 쪽 결재란은 없다 | `tests/unit/test_first_page.py` |
| `RPT-008` | 항목 상태는 다섯 가지다 | `tests/unit/test_model.py` |
| `RPT-009` | 조회 실패·한도 도달·판정 예외는 그 항목만 조회 실패(사유)로 남긴다 | `tests/unit/test_model.py` |
| `RPT-010` | 판정 함수가 없는 항목은 점검 불가(미구현)이다 | `tests/unit/test_model.py` |
| `RPT-011` | 1부 12번은 가짜 OpenObserve 응답으로 판정된다(경계 포함 2분) | `tests/unit/test_multi_source.py` |
