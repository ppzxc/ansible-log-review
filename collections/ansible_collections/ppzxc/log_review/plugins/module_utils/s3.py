"""S3(RustFS) 보관의 순수 부분 — AWS Signature V4, 키 배치, 업로드 계획, 포인터. 표준 라이브러리만.

네트워크는 ansible.builtin.uri 태스크가 한다(이 파일은 요청 헤더만 만든다). 키 배치(docs/spec/storage.md):
    <YYYY-MM>/<run_id>/<실행 디렉터리 상대 경로>   월은 보고서 시간대 기준
    pointer/<run_id>.json                         정기 실행이 모든 파일을 올린 뒤에만 올리는 포인터
"""

from __future__ import annotations

import hashlib
import hmac
import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, TypedDict
from urllib.parse import quote, urlsplit
from zoneinfo import ZoneInfo

from ansible_collections.ppzxc.log_review.plugins.module_utils.common import REPORT_TIMEZONE

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
POINTER_PREFIX = "pointer/"
POINTER_SCHEMA_VERSION = 1
DEFAULT_REGION = "us-east-1"
ACCESS_KEY_ENV = "LOG_REVIEW_S3_ACCESS_KEY"
SECRET_KEY_ENV = "LOG_REVIEW_S3_SECRET_KEY"  # gitleaks:allow — 환경 변수 이름(값 아님)
RUNNER_ONLY_DIRS: tuple[str, ...] = ()  # 이 저장소는 러너 전용 디렉터리가 없다
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".zip": "application/zip",
}
DEFAULT_CONTENT_TYPE = "application/json"
# S3 버킷 이름 규칙(3~63자, 소문자·숫자·.-, 처음과 끝은 소문자·숫자).
BUCKET_PATTERN = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class S3Target(TypedDict):
    endpoint: str
    bucket: str
    access_key: str
    secret_key: str
    region: str


class S3Request(TypedDict):
    url: str
    headers: dict[str, str]


class UploadItem(TypedDict):
    path: str
    rel: str
    key: str
    content_type: str


class Pointer(TypedDict):
    schema_version: int
    run_id: str
    run_kind: str
    started_at: str
    prefix: str


class ResolvedTarget(TypedDict):
    target: S3Target
    problems: list[str]


class UploadOutcome(TypedDict):
    uploaded: int
    failed: list[str]


class S3Error(Exception):
    """S3 요청 실패(연결 불가·2xx/404 밖의 상태). 메시지에 키·서명 값은 넣지 않는다."""


# ------------------------------------------------------------------------------ 서명(AWS Signature V4)
def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _uri_encode(value: object, safe: str = "-_.~") -> str:
    return quote(str(value), safe=safe)


def _canonical_query(query: Mapping[str, Any] | None) -> str:
    pairs = sorted((_uri_encode(k), _uri_encode(v if v is not None else "")) for k, v in (query or {}).items())
    return "&".join(f"{k}={v}" for k, v in pairs)


def sigv4_authorization(
    method: str,
    host: str,
    path: str,
    query: Mapping[str, Any] | None,
    headers: Mapping[str, Any] | None,
    payload_sha256: str,
    access_key: str,
    secret_key: str,
    region: str,
    amz_date: str,
    service: str = "s3",
) -> str:
    """이미 정규화된 ``path``에 대한 Authorization 헤더 값. ``amz_date``는 ``YYYYMMDDTHHMMSSZ``.

    host, x-amz-content-sha256, x-amz-date는 늘 서명한다. ``headers``는 그 밖에 서명할 헤더다.
    """
    signed = {"host": host, "x-amz-content-sha256": payload_sha256, "x-amz-date": amz_date}
    for name, value in (headers or {}).items():
        signed[name.lower()] = str(value).strip()
    names = sorted(signed)
    canonical_headers = "".join(f"{n}:{signed[n]}\n" for n in names)
    signed_headers = ";".join(names)
    canonical_request = "\n".join(
        [method.upper(), path, _canonical_query(query), canonical_headers, signed_headers, payload_sha256]
    )
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()]
    )
    key = _hmac(("AWS4" + secret_key).encode("utf-8"), amz_date[:8])
    for part in (region, service, "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"


def s3_request(
    target: Mapping[str, Any],
    method: str,
    key: str = "",
    query: Mapping[str, Any] | None = None,
    payload_sha256: str | None = None,
    *,
    signed_at: str,
    headers: Mapping[str, str] | None = None,
) -> S3Request:
    """경로 방식 S3 요청 하나의 ``{url, headers}``. ``key`` ''는 버킷 자체(ListObjectsV2).

    ``payload_sha256``은 본문의 hex SHA-256(PUT), 없으면 빈 본문. ``signed_at``은 벽시계 ``YYYY-MM-DDTHH:MM:SSZ``.
    ``headers``는 함께 서명해 보낼 헤더(S3는 서명 안 된 ``x-amz-*``를 거부한다).
    """
    endpoint = str(target.get("endpoint") or "").rstrip("/")
    parts = urlsplit(endpoint)
    host = parts.hostname or ""
    default_port = {"http": 80, "https": 443}.get(parts.scheme)
    if parts.port and parts.port != default_port:
        host = f"{host}:{parts.port}"
    path = f"{parts.path.rstrip('/')}/{_uri_encode(target.get('bucket', ''), safe='')}"
    if key:
        path += "/" + _uri_encode(key, safe="/-_.~")
    stamp = datetime.strptime(signed_at, UTC_FORMAT).strftime("%Y%m%dT%H%M%SZ")
    payload = payload_sha256 or EMPTY_SHA256
    region = str(target.get("region") or DEFAULT_REGION)
    auth = sigv4_authorization(
        method,
        host,
        path,
        query,
        headers,
        payload,
        str(target.get("access_key", "")),
        str(target.get("secret_key", "")),
        region,
        stamp,
    )
    query_text = _canonical_query(query)
    out_headers = dict(headers or {})
    out_headers.update({"Authorization": auth, "x-amz-date": stamp, "x-amz-content-sha256": payload})
    return {
        "url": f"{parts.scheme}://{parts.netloc}{path}{('?' + query_text) if query_text else ''}",
        "headers": out_headers,
    }


# ------------------------------------------------------------------------------ 키 배치·업로드 계획
def _parse_utc(text: object) -> datetime | None:
    for fmt in (UTC_FORMAT, "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return datetime.strptime(str(text or ""), fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def storage_prefix(run: Mapping[str, Any], tz_name: str = REPORT_TIMEZONE) -> str:
    """``<YYYY-MM>/<run_id>/`` — 실행 시작 시각의 보고서 시간대 기준 월."""
    started = _parse_utc(run.get("started_at"))
    if started is None:
        raise ValueError("run.started_at must be YYYY-MM-DDTHH:MM:SSZ")
    local = started.astimezone(ZoneInfo(tz_name or REPORT_TIMEZONE))
    return f"{local.strftime('%Y-%m')}/{run['run_id']}/"


def prefix_for_run_id(run_id: str, tz_name: str = REPORT_TIMEZONE) -> str:
    """실행 ID(``lr-<UTC 시작 시각>``)만으로 보관 prefix를 구한다(재발송이 월을 따로 받지 않게)."""
    m = re.fullmatch(r"lr-(\d{8})T(\d{6})Z", str(run_id))
    if not m:
        raise ValueError("run_id must look like lr-YYYYMMDDTHHMMSSZ")
    started = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S").strftime(UTC_FORMAT)
    return storage_prefix({"run_id": run_id, "started_at": started}, tz_name)


def upload_plan(
    paths: Iterable[str], run_dir: str, prefix: str, exclude: Sequence[str] = RUNNER_ONLY_DIRS
) -> list[UploadItem]:
    """실행 디렉터리의 파일 경로들 → 올릴 목록(상대 경로 순). 러너 전용 디렉터리는 뺀다. 파일은 바꾸지 않는다."""
    root = posixpath.normpath(run_dir)
    plan: list[UploadItem] = []
    for raw in paths:
        path = posixpath.normpath(str(raw))
        if not path.startswith(root + "/"):
            raise ValueError(f"file outside the run directory: {posixpath.basename(path)}")
        rel = path[len(root) + 1 :]
        if any(rel.startswith(d) for d in exclude):
            continue
        content_type = CONTENT_TYPES.get(posixpath.splitext(rel)[1], DEFAULT_CONTENT_TYPE)
        plan.append({"path": path, "rel": rel, "key": prefix + rel, "content_type": content_type})
    return sorted(plan, key=lambda item: item["rel"])


def pointer_key(run_id: str) -> str:
    return f"{POINTER_PREFIX}{run_id}.json"


def pointer_document(run: Mapping[str, Any], prefix: str) -> Pointer:
    return {
        "schema_version": POINTER_SCHEMA_VERSION,
        "run_id": str(run["run_id"]),
        "run_kind": str(run["run_kind"]),
        "started_at": str(run["started_at"]),
        "prefix": prefix,
    }


def resolve_target(config: Mapping[str, Any], access_key: str, secret_key: str) -> ResolvedTarget:
    """``log_review_s3`` 블록 + 환경 변수 키 → ``{target, problems}``.

    문제는 설정 키·환경 변수 이름만 말한다. 값(주소·버킷·키)은 문제 문장에 넣지 않는다.
    """
    endpoint = str(config.get("endpoint") or "").strip()
    bucket = str(config.get("bucket") or "").strip()
    problems: list[str] = []
    if not re.match(r"^https?://[^/\s]+", endpoint):
        problems.append("log_review_s3.endpoint(http:// 또는 https:// 주소) 없음")
    if not BUCKET_PATTERN.match(bucket) or ".." in bucket:
        problems.append("log_review_s3.bucket(S3 버킷 이름 규칙) 없음 또는 규칙 위반")
    missing = [name for name, value in ((ACCESS_KEY_ENV, access_key), (SECRET_KEY_ENV, secret_key)) if not value]
    if missing:
        problems.append("환경 변수 없음: " + ", ".join(missing))
    target: S3Target = {
        "endpoint": endpoint,
        "bucket": bucket,
        "access_key": access_key or "",
        "secret_key": secret_key or "",
        "region": str(config.get("region") or DEFAULT_REGION),
    }
    return {"target": target, "problems": problems}


def upload_outcome(results: Iterable[Mapping[str, Any]]) -> UploadOutcome:
    """``ansible.builtin.uri`` 루프 결과 → 올린 개수와 실패한 파일(상대 경로). 200만 성공이다.

    루프 item은 ``ansible.builtin.stat`` 결과이고 그 ``item``이 업로드 계획 항목(``upload_plan``)이다.
    """
    failed: list[str] = []
    uploaded = 0
    for res in results:
        if res.get("status") == 200:
            uploaded += 1
        else:
            plan_item = ((res.get("item") or {}).get("item")) or {}
            failed.append(str(plan_item.get("rel", "?")))
    return {"uploaded": uploaded, "failed": failed}


def storage_failure(
    problems: Sequence[str], outcome: Mapping[str, Any], run_kind: str, pointer_status: int | None
) -> str:
    """S3 단계의 미룬 실패 사유. 문제가 없으면 ''. 파일 이름·설정 키·환경 변수 이름만 말한다.

    정기 실행의 포인터가 올라가지 못하면(업로드 실패로 건너뜀 포함)
    이번 실행은 다음 정기 실행의 비교 기준이 되지 않는다.
    """
    if problems:
        return "보관 입력: " + "; ".join(problems) + " (업로드하지 않음)"
    parts: list[str] = []
    failed = list(outcome.get("failed") or [])
    if failed:
        parts.append("업로드 실패 파일: " + ", ".join(failed))
    elif not outcome.get("uploaded"):
        parts.append("올린 파일 없음")
    if run_kind == "scheduled" and pointer_status != 200:
        parts.append("포인터 업로드 실패(이번 실행은 다음 정기 실행의 비교 기준이 되지 않음)")
    return ". ".join(parts)
