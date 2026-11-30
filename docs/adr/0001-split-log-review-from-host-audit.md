# ADR-0001: Log Review Report를 Host Audit에서 떼어 로컬 우선 저장소로 옮긴다

- 상태: 채택
- 날짜: 2026-11-30
- 원본: infra-automation `68f1421` (Host Audit의 Log Review Report, infra-automation ADR-0015)
- 스펙: GitHub Issue #1(티켓 #2부터)

## 배경

월간 로그 점검(ISMS-P 2.9.5)의 증적 Log Review Report는 infra-automation Host Audit 정기 실행 안에서 만들어진다. 그런데 Log Review는
호스트에 접속하지 않고 OpenObserve만 읽는다. 로그 점검만 다시 만들거나 로컬에서 시험하려 해도 Host Audit 전체가 돌아야 하고, 판정 필터가
Host Audit 실행 안의 값(호스트 기록, Asset Inventory, 접속 해석 결과, Audit Baseline 포인터)에 기대어 항목 하나를 고칠 때 바뀌는 범위를
가늠하기 어렵다. 결재란이 마지막 쪽에 있어 첫 장 대시보드만 보고 결재하는 흐름과도 맞지 않는다. 취약점 점검은 이미
`ppzxc/vulnerability`로 분리했다(infra-automation ADR-0018).

## 결정

1. **분리**: Log Review Report만 `ppzxc/log-review`(공개)로 옮긴다. 양식은 `ansible-creator init playbook`, 롤·플러그인은 인접 컬렉션
   `ppzxc.log_review`에 두고 FQCN으로 부른다. 구조·품질 게이트·테스트 하네스는 `ppzxc/vulnerability`를 따른다. 이력은 새로 시작하고
   첫 커밋 메시지에 원본 SHA를 남긴다.
2. **범위**: 전월 KST 달력 한 달을 대상으로 1부 로그 검토 19개(회사 검토결과 대장 AK-034 순서), 2부 보안시스템 정책 적정성 9개,
   3부 로그 관리 상태 6개의 A4 HTML 보고서 한 부. 데이터는 OpenObserve 조회 전용 계정의 `POST /api/<org>/_search`만 쓴다.
   2부 FortiGate 자동 조회, 애플리케이션 접속기록 수집, 서명 전자화, webhook 알림은 범위 밖이다.
3. **로컬 우선**: 기본은 로컬 인벤토리와 로컬 출력 디렉터리다. OpenBao, S3(RustFS), 메일은 설정 블록이 있을 때만 쓰고 인증 값은 환경
   변수로만 받는다. 호스트에는 접속하지 않는다.
4. **순수 Python 핵심**: 기간, 쿼리 생성, 조회 결과 정규화, 항목 판정, 보고서 모델, 첫 장 모델은 Ansible과 무관한
   `plugins/module_utils/`의 순수 Python이다. filter는 얇은 어댑터이고 플레이북은 엔진이 만든 쿼리를 `POST _search`로 그대로 보내고
   응답을 그대로 넘긴다.
5. **이행 방법**: 항목마다 원본 테스트를 옮기고(red) 코드를 옮긴다(green). 정기 실행 시각, 인벤토리 그룹 이름, 롤 분할은
   `docs/spec/inventory.md`에 정했다.

## 의도된 이탈(병행 대조에서 차이로 인정)

원본 기준 커밋과 달라지는 부분은 아래 다섯 가지(4번의 D6·D7 포함)뿐이고, 이 밖의 차이는 결함으로 본다.

1. **첫 장 서명란**: 대시보드와 3단 서명란(점검자 → 정보보호관리자 → 정보보호책임자(CISO))을 A4 한 장에 같이 둔다. 마지막 쪽 결재란은
   없앤다. 직책은 `log_review_signoff_roles`로 덮어쓰고 성명·서명·일자는 빈 칸이며 사람 이름은 넣지 않는다.
2. **별도 메일**: ADR-0015는 Host Audit 메일의 세 번째 첨부로 정했으나 분리로 뒤집는다. 메일 한 통에 보고서 한 부를 첨부한다(티켓 7).
3. **실행 ID 접두어 `lr-`**: Host Audit의 `ha-`와 구분한다. 형식은 `lr-<UTC 시작 시각>`이다.
4. **계정·주소 입력 출처**: Host Audit 실행 안의 값 대신 인벤토리와 OpenBao 선언 문서에서 읽는다. 입력이 없으면 조용히 빈 값으로 판정하지
   않고 "일부 자동(사유)" 또는 "조회 실패(사유)"로 나온다. 장비 몫(티켓 7)이 이 입력 출처에서 생기는 두 가지를 더한다:
   - **D6**: 장비 그룹이 비어 있으면 원본은 장비 몫을 조용히 생략했다. 이제는 종류마다 "점검 불가(장비 그룹 비어 있음)" 소제목이 붙고
     항목은 일부 자동이다.
   - **D7**: 장비 관리자 계정 목록이 없고 로그인도 없을 때 원본은 이상 없음이었다. 이제는 사유(`등록된 장비 관리자 계정 목록 없음`)와
     함께 확인 필요다.
5. **전환기 전월 서명본**: 이 저장소의 첫 정기 실행은 선택 설정 `log_review_legacy_signed`가 있을 때만 기존 보관소의 전월 서명본을 읽고,
   없으면 "기준 없음(첫 정기 실행)"으로 적는다(티켓 8).

## 결과

- 운영자는 로컬 인벤토리와 OpenObserve 주소·조회 계정만 주고 로그 점검 보고서를 만든다.
- 판정은 Ansible 없이 pytest로 결정적으로 검증한다(시각·실행 ID 주입, 가짜 OpenObserve).
- 원본 Host Audit의 Log Review는 이 저장소의 첫 커밋부터 동결하고 수정은 이 저장소에서만 한다.
