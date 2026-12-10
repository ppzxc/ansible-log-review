# OpenObserve VRL 파이프라인 설정 가이드

Forgejo HTTP access log에서 사용자, 저장소, 이벤트 타입을 추출하는 OpenObserve 파이프라인 설정 방법.

## 개요

OpenObserve는 **VRL(Vector Remap Language)** 을 사용하여 수집 시점에 로그를 파싱하고 구조화된 필드를 추출합니다. 이를 통해:

- ✅ 쿼리 성능 향상 (저장 전 처리)
- ✅ 저장 비용 절감 (Parquet 압축)
- ✅ SQL 복잡도 감소

## Forgejo HTTP Access Log

### 원본 형식

```
192.0.2.1 - idc-ledger-bot [08/Dec/2026:03:01:27 +0000] "POST /research-institute/idc-access.git/git-receive-pack HTTP/1.1" 200 50 "" "git/2.54.0"
```

### 추출할 필드

| 필드명 | 설명 | 예시 |
|--------|------|------|
| `forgejo_user` | HTTP Basic Auth 사용자 ID | `idc-ledger-bot` |
| `forgejo_repo` | 저장소 경로 (owner/repo) | `research-institute/idc-access` |
| `forgejo_event` | 이벤트 타입 | `clone_fetch`, `push` |
| `forgejo_method` | HTTP 메서드 | `POST`, `GET` |
| `forgejo_status` | HTTP 상태 코드 | `200` |

### 이벤트 타입 분류

| URL 패턴 | 이벤트 | 의미 |
|----------|--------|------|
| `git-upload-pack` | `clone_fetch` | clone, fetch, pull (읽기) |
| `git-receive-pack` | `push` | push (쓰기) |
| `info/refs` | `info` | Git 정보 조회 |
| 기타 | `other` | 비 Git 요청 |

## VRL 파이프라인 함수

```vrl
# Forgejo HTTP access log 파싱
# 입력: body 필드에 HTTP access log 문자열
# 출력: forgejo_user, forgejo_repo, forgejo_event 등 구조화된 필드

# HTTP access log 정규식 패턴 (Apache Combined Log Format 변형)
pattern = r'^(?P<client_ip>\S+) - (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" (?P<status>\d+) (?P<size>\d+) "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'

# body 필드에서 파싱
parsed = parse_regex!(.body, pattern)

# 1. 사용자 추출 (HTTP Basic Auth)
.forgejo_user = if parsed.user != "-" { parsed.user } else { "anonymous" }

# 2. HTTP 상태 코드
.forgejo_status = to_int!(parsed.status)

# 3. 저장소 경로 추출 (/owner/repo.git/git-upload-pack → owner/repo)
.forgejo_repo = if contains(parsed.path, ".git/") || contains(parsed.path, "/git-") {
  # URL에서 owner/repo 추출
  repo_match = parse_regex(parsed.path, r'/([^/]+/[^/.]+)(?:\.git)?/')
  if exists(repo_match[1]) { repo_match[1] } else { "unknown" }
} else {
  "non-git"
}

# 4. 이벤트 타입 (clone/fetch/push)
.forgejo_event = if contains(parsed.path, "git-upload-pack") {
  "clone_fetch"  # 읽기 (clone, fetch, pull)
} else if contains(parsed.path, "git-receive-pack") {
  "push"         # 쓰기 (push)
} else if contains(parsed.path, "info/refs") {
  "info"
} else {
  "other"
}

# 5. HTTP 메서드
.forgejo_method = parsed.method

# 정리: 파싱 임시 변수 삭제
del(parsed)
```

## OpenObserve UI 설정

### 1단계: 파이프라인 생성

1. OpenObserve UI 접속
2. **Pipelines** → **Add Pipeline**
3. 파이프라인 이름: `forgejo-access-log-parser`

### 2단계: Source 설정

```
Source Stream: app_logs
Filter: service_name = "app-forgejo"
```

### 3단계: Function 노드 추가

1. **Add Node** → **Function**
2. 위 VRL 코드 붙여넣기
3. **Test** 버튼으로 테스트

### 4단계: Destination 설정

**옵션 A: 동일 스트림에 필드 추가 (권장)**
```
Destination: app_logs (동일)
```

**옵션 B: 새 스트림으로 라우팅**
```
Destination: forgejo_parsed (새 스트림)
```

### 5단계: 파이프라인 활성화

1. **Save** → **Deploy**
2. 실시간 로그 확인하여 검증

## 검증

### 파이프라인 적용 전 쿼리

```sql
-- regexp_matches 사용 (느림)
SELECT body
FROM app_logs
WHERE service_name = 'app-forgejo'
  AND body LIKE '%git-upload-pack%'
LIMIT 10
```

### 파이프라인 적용 후 쿼리

```sql
-- 구조화된 필드 사용 (빠름)
SELECT host_name AS instance,
       forgejo_user AS user,
       forgejo_repo AS repo,
       forgejo_event AS event,
       forgejo_status AS status,
       _timestamp
FROM app_logs
WHERE service_name = 'app-forgejo'
  AND forgejo_event IN ('clone_fetch', 'push')
LIMIT 10
```

### 예상 결과

| instance | user | repo | event | status |
|----------|------|------|-------|--------|
| git001 | idc-ledger-bot | research-institute/idc-access | push | 200 |
| git001 | forgejo-actions | research-institute/idc-access | clone_fetch | 200 |

## 성능 비교

| 항목 | 파이프라인 전 | 파이프라인 후 |
|------|--------------|--------------|
| 쿼리 복잡도 | 높음 (정규식) | 낮음 (필드 직접 사용) |
| 쿼리 속도 | 느림 | 빠름 |
| 저장 효율 | 낮음 (원본 저장) | 높음 (Parquet 압축) |
| 처리 방식 | 쿼리 시점 | 수집 시점 |

## 로그 점검 코드 연동

파이프라인 적용 후 `forgejo.py` 쿼리가 자동으로 최적화됩니다:

**Graceful Degradation:**
- 파이프라인 필드(`forgejo_user`, `forgejo_repo` 등)가 있으면 사용
- 없으면 `body`에서 Python으로 파싱

## 참고 자료

- [OpenObserve 파이프라인 문서](https://openobserve.ai/blog/how-to-setup-pipelines-in-openobserve)
- [VRL 함수 레퍼런스](https://vector.dev/docs/reference/vrl/)
- [Forgejo 로그 점검 스펙](./forgejo.md)
