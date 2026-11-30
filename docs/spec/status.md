# 3부 로그 관리 상태 (엔진 `status`·`collection`)

3부 6개 중 다섯 항목(수집 공백·보존·시각 동기·백업·알림 이력)을 판정한다. 여섯 번째(전월 서명본)는 서명본 티켓이 채운다.
엔진: `plugins/module_utils/collection.py`(1번), `status.py`(2~5번). 조회는 점검 기간 안의 `POST _search`뿐이다.
수집 대상 호스트·장비는 인벤토리 그룹(`log_review_hosts`, `log_review_fortigate`, `log_review_switches`)에서 온다.
기준 설정은 `log_review_log_management`(report 롤 기본값, 원본 기본값을 옮김)다.

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `STA-001` | 수집 공백: 전월 로그가 하루도 없는 호스트·장비와 일부 날짜가 빈 호스트·장비를 구분해 빈 날짜와 함께 표로 낸다 | `tests/unit/test_collection_gap.py` |
| `STA-002` | 수집 공백 조회가 실패하면 조회 실패이고(조회한 부분의 공백은 남긴다), 수집 대상이 없으면 점검 불가다 | `tests/unit/test_collection_gap.py` |
| `STA-003` | 시각 동기: 미동기·오차 1초 초과는 확인 필요, 판독·도구가 없으면 확인 불가(일부 자동), 조회 실패는 조회 실패 | `tests/unit/test_log_status.py` |
| `STA-004` | 백업: 호스트별 성공 일수·실패·빈 날짜와 유지보수·무결성 검사 실패를 센다. 조회가 실패하면 조회 실패 | `tests/unit/test_log_status.py` |
| `STA-005` | 보존: 선언한 일수를 기준(1년, 개인정보처리시스템 2년)과 대조하는 일부 자동이고 선언이 없으면 점검 불가다 | `tests/unit/test_log_status.py` |
| `STA-006` | 알림 이력은 `_search`로 읽을 수 없어 사람 대조다 | `tests/unit/test_log_status.py` |
| `STA-007` | 첫 장 대시보드의 3부 상태와 확인 필요 목록은 3부 결과와 같다 | `tests/unit/test_log_status.py` |
| `STA-008` | 3부 1~5번의 상태와 결과 표는 golden(원본 68f1421 출력)과 같다 | `tests/unit/test_log_status_golden.py` |
| `STA-009` | 수집 공백 호스트가 있으면 1부 12번은 일부 자동이고 그 호스트를 요약에 적는다 | `tests/unit/test_multi_source.py` |
| `STA-010` | 수집 대상은 인벤토리에서 오고 호스트를 더하면 다음 실행부터 공백 판정에 들어간다. 로그 관리 기준은 기본값이 있다 | `tests/integration/test_playbook.py` |
