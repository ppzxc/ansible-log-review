# AGENTS.md

월간 로그 점검 Log Review Report Ansible playbook 프로젝트. 먼저 `GLOSSARY.md`(용어)와 `docs/adr/`을 읽는다.
문서 목차는 `docs/INDEX.md`(Semaphore 설정·런북·병행 대조). 구조·확장 규칙은 `README.md`와 `docs/spec/*.md`에 있다.

## 규칙

- **OpenObserve는 `POST /api/<org>/_search`만**: 호스트에는 접속하지 않는다. 자격증명·조회 결과를 다루는 태스크는 모두 `no_log: true`.
- **판정은 순수 Python**: `collections/ansible_collections/ppzxc/log_review/plugins/module_utils/`(표준 라이브러리만, mypy strict).
  필터는 얇은 어댑터, 템플릿은 모델을 그리기만 한다. 항목을 더해도 플레이북은 바뀌지 않는다.
- **3-Way Spec**: 태스크 이름 `[ABC-NNN] ...` ↔ `docs/spec/*.md` 표 ↔ `@pytest.mark.spec("ABC-NNN")`를 1:1로 맞춘다.
  `uv run python scripts/validate_specs.py`.
- **테스트 먼저**: 원본(infra-automation `68f1421`) 테스트를 옮기고 red → green. 시각·실행 ID는 주입한다(`log_review_now`).
- **공개 저장소**: 가명만 쓴다(RFC 5737 IP, `example.com`, `host-a`). 시크릿은 환경 변수로만.
- **품질 게이트**: `lefthook install` 후 커밋한다. `--no-verify` 금지. PR에서 CI가 전체 pytest와 molecule을 돈다.

## 명령

```sh
uv sync --all-groups
uv run ansible-galaxy collection install -r collections/requirements.yml -p collections
uv run pytest -m "not slow"      # 빠른 테스트(커밋 hook)
uv run pytest                    # 전체(ansible-playbook E2E 포함)
uv run molecule test             # 컨테이너 + 가짜 OpenObserve E2E(docker 필요)
```
