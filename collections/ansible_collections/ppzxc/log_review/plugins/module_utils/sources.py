"""1부 12번 판정(짧은 시간에 한 계정이 여러 접속 위치에서 로그인). 대표 항목이다.

서버 sshd 로그인 성공(``security_logs``의 ``event_action='ssh_login'``·``event_outcome='success'``)만 본다.
기준은 ``ctx['settings']['sources']``: ``reference``(정상 접속 위치 문서), ``window_seconds``·``min_sources``.
"""

from __future__ import annotations

from typing import Any

from ansible_collections.ppzxc.log_review.plugins.module_utils.items import failed

MULTI = "part1.multi_source_login"
LOGIN_MINUTES = "source_login_minutes"
REFERENCE_FAILURE = "기준 목록"

_SUCCESS = "FROM \"security_logs\" WHERE event_action = 'ssh_login' AND event_outcome = 'success' "
# 한도에 닿으면 잘린 결과로 판정하지 않고 '조회 실패(결과가 조회 한도…)'가 된다(normalize_results).
QUERIES: dict[str, list[dict[str, Any]]] = {
    MULTI: [
        {
            "name": LOGIN_MINUTES,
            "size": 50000,
            "sql": "SELECT user_name, source_address, date_format(_timestamp, '%Y-%m-%d %H:%M', '{offset}') AS minute, "
            "count(*) AS logins, min(_timestamp) AS first_us, max(_timestamp) AS last_us "
            + _SUCCESS
            + "GROUP BY user_name, source_address, minute",
        }
    ]
}


def judge_multi_source(ctx: dict[str, Any]) -> dict[str, Any]:
    r = ctx["results"].get(LOGIN_MINUTES) or {"ok": False, "error": "조회하지 않음"}
    if not r["ok"]:
        return failed(r["error"])
    return failed("판정 미작성")


JUDGES = {MULTI: judge_multi_source}
