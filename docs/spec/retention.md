# 보존 일수 정리 (deliver 롤)

`log_review_output_retention_days`(기본 90)보다 오래된 실행 디렉터리를 정리한다. 실행이 끝날 때 한 번 돈다(check 모드는 건너뜀).
롤: `ppzxc.log_review.deliver`. 태스크 파일: `roles/deliver/tasks/cleanup.yml`. 판정 엔진: `module_utils/retention.py`.

지우는 것은 출력 루트 바로 아래의 `lr-<UTC 시각>` 디렉터리 중 **보존 일수를 넘겼고, 실행 요약(`run.json`)이 있으며, 실패 표지(`failed.json`)가
없는 것**뿐이다. 실패한 실행, 요약이 없는 실행(중간에 죽음), 이번 실행, `pointer/` 같은 다른 이름은 지우지 않는다. 판단 근거가 없으면 남기는
쪽으로 기운다. 보존 일수는 실행 ID의 시작 시각과 이번 실행의 시작 시각(`log_review_now`)으로 센다.

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `RET-001` | `Find the run directories and their markers under the output root` | 러너 | `find`, 읽기 전용 |
| `RET-004` | `Find the summary and failed markers of those directories` | 러너 | `find` `run.json`·`failed.json` |
| `RET-002` | `Remove the run directories older than the retention days` | 러너 | `log_review_expired_runs` 필터 |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `RET-003` | 보존 일수 정리는 실패한 실행·요약 없는 실행·이번 실행·최근 실행의 디렉터리를 지우지 않는다 | `tests/unit/test_deliver_engine.py` |
