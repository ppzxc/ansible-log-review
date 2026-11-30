# 1부 13번과 장비 관리자 로그인 (devices 판정 모듈)

`plugins/module_utils/devices.py`. 1부 13번(같은 계정의 2분 내 sudo 집중)은 이 모듈이 직접 판정하고, 장비 관리자 로그인
(FortiGate 로그인·변경, syslog 스위치 실패·설정 변경)은 1·2·3·4·7·12번 항목에 `sections`(소제목 표)로 덧붙는다
(`EXTENDS`: 다른 모듈이 판정한 서버 결과에 장비 몫을 붙이는 확장점). 서버 판정 모듈은 건드리지 않는다.

## 입력

| 설정 | 출처 |
|---|---|
| `settings.devices.fortigate`·`switch` | 인벤토리 그룹 `log_review_fortigate`·`log_review_switches`(저장소에 관리번호를 두지 않는다) |
| `settings.devices.parsing` | 롤 기본값 `log_review_device_parsing`(원본 기본값: FortiGate 6개 항목 auto, 스위치 2번·4번 partial) |
| `settings.devices.admin_accounts` | 기준 목록 문서 `log_review_reference.device_admin_accounts`(`[{device, accounts}]`) |
| `settings.command_burst` | `log_review_command_burst`(`threshold`·`window_minutes`, 기본 30회·2분) |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `DEV-001` | 장비 목록은 인벤토리 그룹에서 오고 실제 관리번호는 저장소에 없다 | `tests/integration/test_playbook.py` |
| `DEV-002` | 장비 그룹이 비었거나 장비 관리자 계정 목록이 없으면 이상 없음이 아니라 사유가 나온다 | `tests/integration/test_playbook.py` |
| `DEV-003` | 1부 13번과 장비 관리자 로그인의 상태·결과 표는 golden(원본 `68f1421`)과 일치한다 | `tests/unit/test_devices_golden.py` |
| `DEV-004` | 장비 몫은 항목 표 아래 소제목 표로 그려진다 | `tests/integration/test_playbook.py` |
| `DEV-005` | 저장소 기본값에는 실제 장비 관리번호가 없다 | `tests/unit/test_devices_inventory.py` |

## 의도된 이탈 (golden과 다른 곳)

- D6: 원본은 장비 설정이 없거나 장비 그룹이 비면 장비 몫을 조용히 생략했다(`unconfigured` 시나리오의 `sections`가 `[]`).
  이제는 종류마다 `점검 불가(장비 그룹 비어 있음)` 소제목이 붙고 항목은 일부 자동이다.
- D7: 장비 관리자 계정 목록이 없고 로그인도 없을 때 원본은 이상 없음이었다. 이제는 사유(`등록된 장비 관리자 계정 목록 없음`)와
  함께 확인 필요다.
