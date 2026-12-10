"""이번 점검 기간에 부를 OpenObserve 조회 목록. 쿼리는 엔진이 만들고 플레이북은 그대로 보낸다."""

from __future__ import annotations

from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils import (
    accounts,
    collection,
    devices,
    forgejo,
    signed,
    sources,
    status,
)

# 판정 모듈. 후속 티켓은 모듈 하나를 만들고 여기에 한 줄을 더한다.
JUDGE_MODULES = (accounts, collection, sources, status, devices, forgejo, signed)


def registry(name: str) -> dict[str, Any]:
    """판정 모듈들의 ``QUERIES``·``JUDGES`` 표를 합친다. 같은 키가 두 모듈에 있으면 오류."""
    merged: dict[str, Any] = {}
    for module in JUDGE_MODULES:
        for key, value in (getattr(module, name, None) or {}).items():
            if key in merged:
                raise ValueError(f"Log Review 항목 {key}의 {name}가 두 모듈에 있음")
            merged[key] = value
    return merged


def build_queries(period: dict[str, Any] | None) -> list[dict[str, Any]]:
    """``[{'name', 'size', 'body'}]``. ``body``는 ``POST /api/<org>/_search``의 본문 그대로다.

    SQL의 ``{offset}``은 기간의 UTC 오프셋(+09:00)으로 바뀐다.
    """
    period = period or {}
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    queries = registry("QUERIES")
    for key in sorted(queries):
        for spec in queries[key]:
            if spec["name"] in seen:
                raise ValueError(f"Log Review 조회 이름 중복: {spec['name']}")
            seen.add(spec["name"])
            size = int(spec.get("size") or 1000)
            out.append(
                {
                    "name": spec["name"],
                    "size": size,
                    "body": {
                        "query": {
                            "sql": spec["sql"].replace("{offset}", period.get("utc_offset", "+09:00")),
                            "start_time": int(period.get("start_us") or 0),
                            "end_time": int(period.get("end_us") or 0),
                            "from": 0,
                            "size": size,
                        }
                    },
                }
            )
    return out
