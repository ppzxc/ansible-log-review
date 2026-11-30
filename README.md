# ansible-log-review

월간 로그 점검(ISMS-P 2.9.5)의 증적 **Log Review Report**를 만든다. 전월 KST 달력 한 달의 OpenObserve 로그를 읽어 A4 HTML 보고서 한 부를 로컬 실행 디렉터리에 쓴다.
infra-automation Host Audit에서 분리한 저장소이고 구조는 `ppzxc/vulnerability`를 따른다(`docs/adr/0001`).

## 실행

```sh
export LOG_REVIEW_OPENOBSERVE_URL=https://openobserve.example.com
export LOG_REVIEW_OPENOBSERVE_USERNAME=...   # 조회 전용 계정
export LOG_REVIEW_OPENOBSERVE_PASSWORD=...
uv run ansible-playbook site.yml                                      # 수시 실행(on_demand, 시험용)
uv run ansible-playbook site.yml -e log_review_run_kind=scheduled     # 정기 실행
```

산출물: `${LOG_REVIEW_OUTPUT_ROOT:-./output}/<run_id>/log-review-<run_id>.html`. check 모드(`--check`)에서는 보고서를 만들지 않는다.
첫 장은 대시보드와 3단 서명란(점검자 → 정보보호관리자 → 정보보호책임자(CISO))이 A4 한 장에 같이 있다.

전달(`log_review_s3`·`log_review_mail` 블록이 있을 때만): S3 보관(`<YYYY-MM>/<run_id>/`), 정기 실행 포인터, 별도 메일, 보존 일수 정리.
키·비밀번호는 환경 변수(`LOG_REVIEW_S3_ACCESS_KEY`·`LOG_REVIEW_S3_SECRET_KEY`·`LOG_REVIEW_SMTP_PASSWORD`)로만 받는다. 메일만 실패했으면
`uv run ansible-playbook playbooks/resend_report.yml -e log_review_resend_run_id=lr-...`로 다시 보낸다(`docs/spec/deliver.md`, `storage.md`, `mail.md`, `retention.md`).

## 구조

```
site.yml                      prepare → search → signed(전월 서명본 확인) → report → deliver (모두 러너 localhost)
playbooks/register_signed.yml    서명본 등록(접수 폴더 PDF + 실행 ID·SHA-256, docs/spec/signed.md)
playbooks/resend_report.yml      보관본으로 같은 메일을 다시 보낸다(보고서를 다시 만들지 않음)
inventory/                    예시 인벤토리(가명): hosts.yml(그룹) + group_vars/(변수). 그룹 이름은 docs/spec/inventory.md
collections/ansible_collections/ppzxc/log_review/
  plugins/module_utils/       순수 Python 엔진(기간·쿼리·정규화·판정·모델)
  plugins/filter/             엔진의 얇은 어댑터
  roles/{prepare,search,signed,report,deliver}
docs/spec/*.md                3-Way Spec 표(run, search, rendering, openbao), 인벤토리·롤 분할·정기 실행 시각
docs/adr/                     결정 기록
tests/{unit,integration}      엔진 경계(주)와 플레이북 경계(E2E, 가짜 OpenObserve)
molecule/default              컨테이너 + 가짜 OpenObserve E2E
```

항목은 엔진의 판정 모듈(`module_utils/sources.py` 같은 파일)에 `QUERIES`·`JUDGES`를 두고 `queries.JUDGE_MODULES`에 한 줄 더해 확장한다.
이 시점에 판정이 있는 항목은 1부 12번이고, 나머지는 `점검 불가(미구현)`(또는 사유가 있는 점검 불가·사람 대조)으로 나온다.
