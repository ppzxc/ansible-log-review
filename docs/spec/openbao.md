# OpenBao 모드 (openbao 롤, 읽기 전용)

인벤토리에 `log_review_openbao` 블록이 있으면 설정을 OpenBao에서 읽는다. 블록이 없으면 OpenBao를 부르지 않고 로컬 설정
(환경 변수 `LOG_REVIEW_OPENOBSERVE_*`, 인벤토리 `log_review_reference`)만 쓴다.
롤: `ppzxc.log_review.openbao`(`site.yml` 첫 플레이, 실행 준비보다 앞). 태스크 파일: `roles/openbao/tasks/main.yml`.
핵심: `plugins/module_utils/openbao.py`(읽기 지점, vulnerability의 `openbao_connection` 읽기 코드를 복사·축소),
`openbao_settings.py`(문서 읽기·검사), lookup `ppzxc.log_review.openbao_settings`. 공통 컬렉션 추출은 범위 밖이다.

## 설정

```yaml
log_review_openbao:
  addr: https://openbao.example.com:8200   # 없으면 환경 변수 VAULT_ADDR. 기본값 없음
  namespace: infra                         # 기본 infra (X-Vault-Namespace)
  validate_certs: true                     # 기본 true. 환경 변수 VAULT_SKIP_VERIFY=true로도 끈다
  cacert: /etc/pki/openbao-ca.pem          # 선택. 또는 VAULT_CACERT
```

| 환경 변수 | 뜻 |
|---|---|
| `VAULT_ROLE_ID`, `VAULT_SECRET_ID` | AppRole 인증 값. **환경 변수로만** 받는다. 블록에 `role_id`·`secret_id`·`token` 같은 키가 있으면 값을 밝히지 않고 실패한다 |
| `VAULT_ADDR`, `VAULT_CACERT`, `VAULT_SKIP_VERIFY` | 블록에 없을 때 쓰는 주소·CA·검증 끄기 |

병행 기간에는 기존 Host Audit 계열 AppRole 권한으로 돈다(전용 AppRole은 infra-automation에서 Log Review를 지울 때 만든다).

## 읽는 문서와 필요한 읽기 경로

KV v2, 읽기(`read`)만 필요하다(쓰기·`list` 없음). 정책 자체는 infra-automation에 남는다
(`openbao/policies/openobserve-readonly.hcl`, `config-host-audit.hcl` 참고).

| 문서 | KV v2 정책 경로 | 쓰임 | 스키마 | 읽지 못하면 |
|---|---|---|---|---|
| `inventory/services/openobserve` | `inventory/data/services/openobserve` | OpenObserve 주소 `url`, 조직 `org`, `ca_file` | `service_openobserve.schema.json` | 실패 |
| `secrets/services/openobserve/readonly` | `secrets/data/services/openobserve/readonly` | 조회 전용 `username`·`password` | `basic_auth.schema.json` | 실패 |
| `inventory/config/log_review` | `inventory/data/config/log_review` | 기준 목록(`log_review_reference`): 정상 출발지, **Forgejo 설정** 등 | `log_review.schema.json` | 실패, 스키마 위반도 실패 |
| `inventory/config/host_audit` | `inventory/data/config/host_audit` | 메일 받는 사람 `mail_recipients` | `host_audit.schema.json` | 문서가 없으면 받는 사람 없음, 읽기 거부·형식 위반은 실패 |
| `inventory/assets/<이름>/endpoints` | `inventory/data/assets/+/endpoints` | 대상 호스트·장비의 접속 주소(1부 6·7번 관리 호스트 주소, `sources.md`) | 스키마 검사 없음, 주소만 읽음 | 문서가 없으면(404) 주소 없음, 읽기 거부·연결 오류는 실패 |

### Forgejo 설정 (OpenBao)

`inventory/config/log_review` 문서에 `forgejo` 필드를 추가합니다:

```json
{
  "normal_sources": [...],
  "forgejo": {
    "instances": ["ns0266"],
    "developers": [
      {"repo": "research-institute/idc-access", "users": ["idc-ledger-bot", "forgejo-actions"]}
    ],
    "push_threshold": 10,
    "push_window_minutes": 10
  }
}
```

인벤토리 `log_review_forgejo` 그룹은 OpenBao 미설정 시 fallback입니다.

AppRole 로그인(`auth/approle/login`)도 쓴다. 스키마는 `schemas/openbao/`(`index.yml`이 문서 경로와 짝을 짓는다).
결과는 실행 중 팩트다: `log_review_openobserve`(비밀 없음), `log_review_openobserve_username`·`_password`, `log_review_reference`,
`log_review_mail_recipients`(전달 롤이 읽는다).

## 실패

읽지 못하거나(404·403·연결 오류·로그인 실패) 문서가 계약에 맞지 않으면 실행이 이 단계에서 실패한다. 빈 값으로 판정하지 않고,
점검 기간·실행 디렉터리·조회는 시작하지 않는다. 사유는 문서 경로·HTTP 상태·키 이름뿐이며 값(주소·계정·비밀)은 없다.
태스크는 모두 `no_log`지만 사유는 lookup이 표시 채널로 낸다.

## 태스크

| Spec ID | Task Name | 대상 | 비고 |
|---|---|---|---|
| `BAO-001` | `Read the Log Review settings from OpenBao (AppRole from the environment)` | 러너 | 블록이 있을 때만, `no_log` |
| `BAO-002` | `Apply the OpenBao settings to the run` | 러너 | 팩트로만 둔다, `no_log` |

## 규칙

| Spec ID | 규칙 | 검증 |
|---|---|---|
| `BAO-003` | 블록이 없으면 OpenBao를 부르지 않고 로컬 설정으로 보고서가 나온다 | `tests/integration/test_openbao.py` |
| `BAO-004` | 블록이 있으면 OpenObserve 주소·자격증명, 설정 문서, 메일 받는 사람을 OpenBao에서 읽는다 | `tests/unit/test_openbao_settings.py`, `tests/integration/test_openbao.py` |
| `BAO-005` | 읽지 못하거나 스키마에 맞지 않으면 사유와 함께 실패하고 빈 값으로 판정하지 않는다 | `tests/unit/test_openbao_settings.py`, `tests/integration/test_openbao.py` |
| `BAO-006` | AppRole 값은 환경 변수로만 받고 인벤토리 블록에 있으면 값을 밝히지 않고 거부한다 | `tests/unit/test_openbao_settings.py`, `tests/integration/test_openbao.py` |
| `BAO-007` | OpenBao 응답·자격증명을 다루는 태스크는 모두 no_log다 | `tests/integration/test_openbao.py` |
