# 실행 준비 (prepare 롤)

실행당 한 번, 러너 localhost에서 실행 구분을 확인하고 시작 시각·실행 ID·점검 기간·조회 목록·실행 디렉터리를 정한다.
롤: `ppzxc.log_review.prepare`. 태스크 파일: `roles/prepare/tasks/main.yml`. 엔진: `plugins/module_utils/period.py`.

## 입력

| 변수 | 기본값 | 뜻 |
|---|---|---|
| `log_review_run_kind` | `on_demand` | `scheduled`(정기, 매월 1일) 또는 `on_demand`(수시, 시험용) |
| `log_review_output_root` | `$LOG_REVIEW_OUTPUT_ROOT` 또는 `<playbook_dir>/output` | 실행 디렉터리의 상위 경로(절대 경로) |
| `log_review_timezone` | `Asia/Seoul` | 점검 기간 달력과 보고서 시각 표기 시간대 |
| `log_review_now` | `""` | 테스트용 주입 시각(`YYYY-MM-DDTHH:MM:SSZ`). 비우면 지금(UTC) |

## 출력 디렉터리

```
<log_review_output_root>/<run_id>/            (0700, 실행마다 하나)
└── log-review-<run_id>.html                  (0600, A4 보고서 한 부)
```

실행 ID는 `lr-<UTC 시작 시각>`(예: `lr-20261031T220005Z`)이다. Host Audit의 `ha-`와 구분한다.
check 모드에서는 실행 디렉터리도 보고서도 만들지 않는다.

## 점검 기간

실행 시작 시각이 속한 보고서 시간대(KST) 달의 **전월 1일 00:00 ~ 말일 24:00**이다. 끝은 포함하지 않는다(다음 달 1일 00:00 미만).
UTC로는 아직 말일이어도 KST로 1일이면 그 달을 센다(월말·연초 경계).

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `RUN-001` | `Assert the run inputs are supported` | 러너 | `ansible.builtin.assert` |
| `RUN-002` | `Fix the run start time and run ID` | 러너 | 주입 시각(`log_review_now`)이 있으면 그 값 |
| `RUN-003` | `Fix the review period and the OpenObserve searches` | 러너 | 기간·쿼리는 엔진이 만든다 |
| `RUN-004` | `Create the run directory` | 러너 | check 모드에서는 건너뜀 |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `RUN-005` | 점검 기간은 전월 KST 달력 한 달이고 월말·연초·윤년 경계에서도 맞다 | `tests/unit/test_period.py` |
| `RUN-006` | 실행 ID는 `lr-<UTC 시작 시각>`이다 | `tests/unit/test_period.py` |
| `RUN-007` | 실행 구분 기본값은 `on_demand`이고 `scheduled`를 받는다 | `tests/unit/test_period.py` |
