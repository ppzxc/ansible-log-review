# ppzxc.log_review.prepare

실행 ID(`lr-YYYYMMDDTHHMMSSZ`)와 실행 디렉터리를 정한다. 시각은 `log_review_now`로 주입할 수 있다(테스트용).

## 입력(defaults)

| 변수 | 뜻 |
|---|---|
| `log_review_run_kind` | `scheduled`(정기) 또는 `on_demand`(수시, 기본) |
| `log_review_output_root` | 출력 루트. 실행 디렉터리는 `<root>/<run_id>/` |
| `log_review_timezone` | 점검 기간 계산에 쓰는 시간대 |
| `log_review_now` | 현재 시각 주입(기본: 실제 시각) |
