"""보존 일수가 지난 실행 디렉터리 판정. 순수 Python.

지우는 것은 출력 루트 바로 아래의 ``lr-<UTC 시각>`` 디렉터리 중, 보존 일수를 넘겼고 실행 요약(run.json)이 있으며
실패 표지(failed.json)가 없는 것뿐이다. 요약이 없으면(중간에 죽은 실행) 남긴다 — 판단 근거가 없으면 남기는 쪽으로 기운다.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

RUN_DIR = re.compile(r"^lr-(\d{8}T\d{6}Z)$")


def expired_runs(
    dirs: Sequence[Mapping[str, Any]],
    files: Sequence[Mapping[str, Any]],
    now: str,
    retention_days: int,
    current_dir: str,
) -> list[str]:
    """지울 실행 디렉터리 경로(정렬). ``dirs``·``files``는 ``ansible.builtin.find`` 결과의 files 항목이다."""
    cutoff = datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC) - timedelta(days=int(retention_days))
    present: dict[str, set[str]] = {}
    for f in files:
        parent, name = posixpath.split(str(f["path"]))
        present.setdefault(parent, set()).add(name)
    out = []
    for d in dirs:
        path = str(d["path"]).rstrip("/")
        m = RUN_DIR.match(posixpath.basename(path))
        if not m or path == current_dir.rstrip("/"):
            continue
        started = datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        names = present.get(path, set())
        if started < cutoff and "run.json" in names and "failed.json" not in names:
            out.append(path)
    return sorted(out)
