"""OpenBao 읽기 지점(읽기 전용). vulnerability의 ``openbao.Reader``를 Log Review에 맞게 줄여 복사했다.

공통 컬렉션 추출은 범위 밖이다(spec #1). 인증 값은 환경 변수로만 받는다.

* 설정은 인벤토리 변수 ``log_review_openbao`` 블록(비밀 없음): ``addr``(없으면 환경 변수 ``VAULT_ADDR``),
  ``namespace``(기본 ``infra``), ``validate_certs``(기본 true, 환경 변수 ``VAULT_SKIP_VERIFY``), ``cacert``(또는 ``VAULT_CACERT``).
* 인증은 AppRole뿐이고 ``VAULT_ROLE_ID``·``VAULT_SECRET_ID``로만 받는다. 블록에 role_id·secret_id·token 같은 키가
  있으면 값을 밝히지 않고 거부한다. 로그인은 Reader마다 한 번이다.
* 마운트는 ``inventory``·``secrets``(KV v2). 없는 문서(404)는 실패, ``required=False``만 ``{}``. 403·연결 오류는 항상 실패.
* 오류 메시지에는 문서 경로와 HTTP 상태·예외 종류만 넣는다(응답 본문·인증 값 없음).
"""

from __future__ import annotations

import copy
import json
import os
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils import openbao_http

DEFAULT_NAMESPACE = "infra"
MOUNTS = ("inventory", "secrets")
TIMEOUT = 5
ROLE_ENV, SECRET_ENV, TOKEN_ENV = "VAULT_ROLE_ID", "VAULT_SECRET_ID", "VAULT_TOKEN"
CONFIG_KEYS = frozenset({"addr", "namespace", "validate_certs", "cacert"})
CREDENTIAL_KEYS = frozenset({"role_id", "secret_id", "token", "vault_role_id", "vault_secret_id", "vault_token"})


class OpenBaoError(Exception):
    """OpenBao 읽기 실패. 메시지에는 문서 경로·상태만 있다."""


class _NotFound(Exception):
    pass


def _truthy(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def _check_config(config: Any) -> Mapping[str, Any]:
    if config is None:
        return {}
    if not isinstance(config, Mapping):
        raise OpenBaoError("log_review_openbao는 설정 맵이어야 합니다(addr, namespace …)")
    leaked = sorted(str(k) for k in config if str(k).lower() in CREDENTIAL_KEYS)
    if leaked:
        raise OpenBaoError(
            f"log_review_openbao에 인증 값 키 {leaked}를 두 수 없습니다. AppRole 인증 값은 환경 변수"
            f" {ROLE_ENV}·{SECRET_ENV}로만 받습니다"
        )
    unknown = sorted(str(k) for k in config if k not in CONFIG_KEYS)
    if unknown:
        raise OpenBaoError(f"log_review_openbao의 알 수 없는 키: {unknown} (쓸 수 있는 키: {sorted(CONFIG_KEYS)})")
    return config


class Reader:
    """한 번의 lookup 호출이 쓰는 읽기 객체. 한 Reader가 읽은 문서는 다시 HTTP로 읽지 않는다."""

    def __init__(self, config: Mapping[str, Any] | None, env: Mapping[str, str] | None = None) -> None:
        cfg = _check_config(config)
        self.env: Mapping[str, str] = os.environ if env is None else env
        addr = str(cfg.get("addr") or self.env.get("VAULT_ADDR") or "").rstrip("/")
        if not addr:
            raise OpenBaoError("OpenBao 주소가 없습니다(log_review_openbao.addr 또는 환경 변수 VAULT_ADDR)")
        self.addr = addr
        self.namespace = str(cfg.get("namespace") or DEFAULT_NAMESPACE)
        validate = cfg.get("validate_certs")
        self.verify = (
            (not _truthy(self.env.get("VAULT_SKIP_VERIFY", ""))) if validate in (None, "") else _truthy(validate)
        )
        self.cacert = str(cfg.get("cacert") or self.env.get("VAULT_CACERT") or "")
        self._token = ""
        self._memo: dict[str, Any] = {}
        self._opener_cache: urllib.request.OpenerDirector | None = None

    def token(self) -> str:
        if not self._token:
            # 1. 환경 변수 VAULT_TOKEN이 있으면 그대로 사용
            tok = self.env.get(TOKEN_ENV, "")
            if tok:
                self._token = str(tok)
                return self._token
            # 2. AppRole 로그인
            role, secret = self.env.get(ROLE_ENV, ""), self.env.get(SECRET_ENV, "")
            if not (role and secret):
                raise OpenBaoError(
                    f"OpenBao 인증 정보가 없습니다(환경 변수 {TOKEN_ENV} 또는 AppRole: {ROLE_ENV}와 {SECRET_ENV})"
                )
            req = urllib.request.Request(
                self.addr + "/v1/auth/approle/login",
                data=json.dumps({"role_id": role, "secret_id": secret}).encode(),
                method="POST",
                headers={"X-Vault-Namespace": self.namespace, "Content-Type": "application/json"},
            )
            try:
                data = self._send(req, "AppRole 로그인")
            except _NotFound:
                raise OpenBaoError("AppRole 로그인 경로가 없습니다(HTTP 404)") from None
            tok = (data.get("auth") or {}).get("client_token")
            if not tok:
                raise OpenBaoError("AppRole 로그인 응답에 토큰이 없습니다")
            self._token = str(tok)
        return self._token

    def read(self, doc: str, required: bool = True) -> Any:
        mount, _, rest = doc.partition("/")
        if mount not in MOUNTS or not rest:
            raise OpenBaoError(f"알 수 없는 문서 경로입니다: {doc} (마운트는 {', '.join(MOUNTS)})")
        if doc not in self._memo:
            req = urllib.request.Request(
                f"{self.addr}/v1/{mount}/data/{rest}",
                headers={"X-Vault-Token": self.token(), "X-Vault-Namespace": self.namespace},
            )
            try:
                data = self._send(req, doc)
            except _NotFound:
                if required:
                    raise OpenBaoError(f"필수 문서가 없습니다: {doc} (HTTP 404)") from None
                data = {}
            self._memo[doc] = (data.get("data") or {}).get("data") or {}
        out: Any = self._memo[doc]
        return copy.deepcopy(out)

    def _context(self) -> ssl.SSLContext | None:
        if not self.addr.startswith("https"):
            return None
        if not self.verify:
            return ssl._create_unverified_context()
        if self.cacert:
            try:
                return ssl.create_default_context(cafile=self.cacert)
            except (OSError, ssl.SSLError) as exc:
                raise OpenBaoError(
                    f"OpenBao CA 파일을 읽을 수 없습니다: {self.cacert} ({type(exc).__name__})"
                ) from None
        return None

    def _opener(self) -> urllib.request.OpenerDirector:
        """SSLContext와 opener는 Reader마다 한 번만 만든다(CA 파일 오류도 첫 요청에서 한 번 난다)."""
        if self._opener_cache is None:
            self._opener_cache = openbao_http.build_opener(self._context())
        return self._opener_cache

    def _send(self, req: urllib.request.Request, what: str) -> Any:
        try:
            with openbao_http.urlopen(req, timeout=TIMEOUT, opener=self._opener()) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise _NotFound() from None
            hint = ""
            if 300 <= exc.code < 400:
                hint = " — 리다이렉트는 따르지 않습니다(토큰 재전송 방지). 주소를 활성 노드로 지정하세요"
            raise OpenBaoError(f"OpenBao 조회 실패: {what} (HTTP {exc.code}){hint}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise OpenBaoError(f"OpenBao 접속 실패: {what} ({type(exc).__name__})") from None
