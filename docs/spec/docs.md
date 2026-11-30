# 운영 문서 (Semaphore 템플릿·런북·병행 대조)

운영자가 문서만 보고 Semaphore에서 이 프로젝트를 돌리고 월간 점검을 마치게 한다. 태스크가 없는 문서 규칙이라 모두 규칙 행이고
검증은 `tests/unit/test_docs.py`다. 원본 infra-automation `docs/host_audit.md` §18 태스크 매트릭스는 영역별 스펙 표
(`run`, `search`, `accounts`, `sources`, `devices`, `status`, `rendering`, `openbao`, `storage`, `mail`, `deliver`, `retention`, `signed`)로 옮겨져 있고
`scripts/validate_specs.py`가 표·태스크 이름·시험의 1:1을 확인한다.

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `DCS-001` | 런북(`docs/runbooks/monthly-log-review.md`)은 점검 절차·보완 절차·서명본 등록·기록 양식·관찰 목록을 이 저장소의 플레이북·변수 이름으로 적고 `docs/INDEX.md`에서 링크된다 | `tests/unit/test_docs.py` |
| `DCS-002` | Semaphore 설정 문서(`docs/semaphore-setup.md`)에 정기·수시·재발송·서명본 등록 템플릿 4종의 설정(플레이북·변수·일정)과, 인벤토리가 static이라 설정을 인벤토리 변수와 Environment로 넣는다는 점·필요한 환경 변수·AppRole 읽기 경로가 있다 | `tests/unit/test_docs.py` |
| `DCS-003` | 문서가 가리키는 템플릿 플레이북이 저장소에 있고 서명본 등록은 정기 실행만 받는다고 적는다 | `tests/unit/test_docs.py` |
| `DCS-004` | 병행 대조 절차(같은 기간 수동 실행, 항목별 상태·결과 표 행 수 비교)와 허용 차이(의도된 이탈 5개)가 `docs/runbooks/parallel-comparison.md`에 있다 | `tests/unit/test_docs.py` |
| `DCS-005` | 근거 조사 문서(`docs/research/log-review-isms-criteria-2026-11.md`)가 옮겨져 있다 | `tests/unit/test_docs.py` |
| `DCS-006` | 공개 문서에 실제 IP(RFC 5737 밖)·장비 관리번호·시크릿 값·실제 메일 주소·내부 호스트명이 없다 | `tests/unit/test_docs.py` |
