# 1부 6·7·12번 출발지와 관리 호스트 주소 (엔진 `sources`)

1부 6번(관리 호스트에서 온 재로그인), 7번(허용 목록 밖 출발지), 12번(짧은 시간 다중 출발지)을 판정한다. 서버 sshd 로그인 성공만 본다.
엔진: `plugins/module_utils/sources.py`. 기준 목록 문서(`log_review_reference`, 로컬은 인벤토리 변수, OpenBao 모드는
`inventory/config/log_review`)는 `normal_sources`(정상 출발지), `internal_addresses`(인벤토리로 계산되지 않는 내부 주소 대응),
`personal_info_systems`(개인정보처리시스템), `excluded_sources`(6·7번에서 뺄 예외 출발지)를 가진다. 공개 저장소에는 값을 두지 않는다.

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `SCE-001` | 기준 목록 문서가 없거나 읽지 못하거나 형식이 틀리면 6·7·12번은 `조회 실패(기준 목록)`이다. 조용히 빈 목록으로 판정하지 않는다 | `tests/unit/test_sources.py` |
| `SCE-002` | 6번: 출발지가 관리 호스트 주소인 로그인 묶음을 호스트·계정별로 낸다. 자기 자신에게서 온 로그인은 뺀다 | `tests/unit/test_sources.py` |
| `SCE-003` | 7번: 정상 출발지(IP·CIDR, IPv6 포함) 밖이면서 관리 호스트 주소가 아닌 로그인 묶음을 낸다 | `tests/unit/test_sources.py` |
| `SCE-004` | 결과 행의 개인정보처리시스템 칸은 예·아니오이고, 문서에 목록이 없으면 미지정이다 | `tests/unit/test_sources.py` |
| `SCE-005` | 수집 공백 호스트가 있으면 6·7·12번은 일부 자동이고 그 호스트를 요약에 적는다 | `tests/unit/test_sources.py` |
| `SCE-006` | 로그인 조회가 실패하면 6·7번만 그 사유로 조회 실패다 | `tests/unit/test_sources.py` |
| `SCE-007` | 예외 출발지는 6·7번 행에서 빼고 요약에 `예외 N건`으로 센다. 예외 주소 형식이 틀리면 기준 목록 조회 실패다 | `tests/unit/test_sources.py` |
| `SCE-008` | IPv4-mapped IPv6 출발지는 IPv4 주소로 판정한다 | `tests/unit/test_sources.py` |
| `SCE-009` | 6·7번의 상태와 결과 표는 golden(원본 68f1421 출력)과 같다 | `tests/unit/test_sources_golden.py` |
| `SCE-010` | 관리 호스트 주소는 대상(수집 호스트·FortiGate·스위치)의 인벤토리 `ip`·`ansible_host`에서 오고, IP가 아닌 값·루프백·여러 호스트에 걸친 주소는 뺀다 | `tests/unit/test_managed_addresses.py` |
| `SCE-011` | OpenBao 모드는 대상마다 `inventory/assets/<이름>/endpoints`의 주소를 읽어 더한다. 문서가 없으면(404) 주소 없음이고 읽기 거부·연결 오류는 실패다 | `tests/unit/test_openbao_settings.py`, `tests/unit/test_managed_addresses.py` |
| `SCE-012` | 로컬 인벤토리 주소로 6번이 출발 호스트를 가리키고, 기준 목록 문서가 없으면 6·7번은 조회 실패이며 보고서는 나온다. 호스트에는 접속하지 않는다(플레이는 러너에서만 돈다) | `tests/integration/test_sources.py` |
| `SCE-013` | OpenBao 모드의 Endpoint 주소가 문서의 `internal_addresses`보다 먼저 쓰인다 | `tests/integration/test_sources.py` |

## 주소 출처 (호스트에 접속하지 않음)

| 출처 | 로컬 모드 | OpenBao 모드 |
|---|---|---|
| 인벤토리 `ip`·`ansible_host` | 읽음 | 읽음 |
| Asset Endpoint 문서 주소 | 없음 | 읽음(읽기 `inventory/data/assets/<이름>/endpoints`, 문서가 없으면 없음) |
| 계산되지 않는 주소 | 기준 목록 `internal_addresses` | 같음 |

판정 우선순위는 계산된 주소(인벤토리·Endpoint)가 먼저, 그다음 `internal_addresses`다. 기준 목록 문서가 없거나 읽지 못하면 조용히 빈 값으로
판정하지 않고 6·7·12번이 `조회 실패(기준 목록)`이다(OpenBao 모드는 읽지 못하면 실행이 실패한다, `openbao.md`).
