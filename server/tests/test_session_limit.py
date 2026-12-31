"""A sign-in ends CSFM_SESSION_MAX_AGE after it started, even while the console is in use."""
from __future__ import annotations

import time

from conftest import login


def test_active_session_still_ends(client, settings, monkeypatch):
    login(client)
    real = time.time
    for hours in (3, 6, 7.9):  # each response renews the cookie itself
        monkeypatch.setattr(time, "time", lambda h=hours: real() + h * 3600)
        assert client.get("/devices", follow_redirects=False).status_code == 200
    monkeypatch.setattr(time, "time", lambda: real() + settings.session_max_age + 60)
    r = client.get("/devices", follow_redirects=False)
    assert r.status_code == 303 and "/login" in r.headers["location"]
