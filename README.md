# log-review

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

## 구조

```
site.yml                      prepare → search → report (모두 러너 localhost)
inventory/hosts.yml           예시 인벤토리(가명). 그룹 이름은 docs/spec/inventory.md
collections/ansible_collections/ppzxc/log_review/
  plugins/module_utils/       순수 Python 엔진(기간·쿼리·정규화·판정·모델)
  plugins/filter/             엔진의 얇은 어댑터
  roles/{prepare,search,report}
docs/spec/*.md                3-Way Spec 표(run, search, rendering, openbao), 인벤토리·롤 분할·정기 실행 시각
docs/adr/                     결정 기록
tests/{unit,integration}      엔진 경계(주)와 플레이북 경계(E2E, 가짜 OpenObserve)
molecule/default              컨테이너 + 가짜 OpenObserve E2E
```

항목은 엔진의 판정 모듈(`module_utils/sources.py` 같은 파일)에 `QUERIES`·`JUDGES`를 두고 `queries.JUDGE_MODULES`에 한 줄 더해 확장한다.
이 시점에 판정이 있는 항목은 1부 12번이고, 나머지는 `점검 불가(미구현)`(또는 사유가 있는 점검 불가·사람 대조)으로 나온다.
