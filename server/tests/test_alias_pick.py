"""Port forward and firewall rule forms offer the aliases to pick from, and refuse alias names that do not exist."""
from __future__ import annotations

import gzip

import pytest
from conftest import auth, csrf_from, enroll, login, make_key
from sqlalchemy import select
from test_config_view import CONFIG

from app.models import Policy, PolicyType, Role, Task, TaskType
from app.services import aliasref, apiops
from app.services.policies import PolicyError, port_forward_rule

KNOWN = [{"name": "Web_Servers", "type": "host", "descr": ""}, {"name": "Office", "type": "network", "descr": ""},
         {"name": "Web_Ports", "type": "port", "descr": ""}]


def _forward(**fields):
    return port_forward_rule({"dstport": "443", "target": "192.168.1.10", **fields})


def test_alias_names_are_checked():
    aliasref.check_references([_forward(src="Office", target="Web_Servers", dstport="Web_Ports")], KNOWN, "here")
    aliasref.check_references([_forward(src="203.0.113.0/24", dst="wan address")], KNOWN, "here")  # no aliases
    with pytest.raises(PolicyError, match="no alias Web_Server here .did you mean Web_Servers"):
        aliasref.check_references([_forward(target="Web_Server")], KNOWN, "here")
    with pytest.raises(PolicyError, match="did you mean Office"):
        aliasref.check_references([_forward(src="office")], KNOWN, "here")  # names are case-sensitive
    with pytest.raises(PolicyError, match="Web_Ports is a port alias"):
        aliasref.check_references([_forward(src="Web_Ports")], KNOWN, "here")
    with pytest.raises(PolicyError, match="Office is a network alias, not a port alias"):
        aliasref.check_references([_forward(dstport="Office")], KNOWN, "here")
    with pytest.raises(PolicyError, match="no alias Nope here"):
        aliasref.check_references([_forward(src="Nope")], KNOWN, "here")


@pytest.mark.changes
def test_firewall_page_offers_its_aliases_and_refuses_a_typo(client, db, agent):
    creds = enroll(agent, make_key(db))
    did = creds["device_id"]
    agent.post("/api/agent/v1/backups", content=gzip.compress(CONFIG), headers=auth(creds["token"]))
    csrf = login(client)
    page = client.get(f"/devices/{did}/configuration").text
    assert 'list="pick-endpoint"' in page and 'list="pick-host"' in page and 'list="pick-port"' in page
    assert '<option value="Web_Servers" label="host alias: Front end">' in page
    assert '<option value="Office" label="network alias">' in page
    assert '<option value="lan net" label="LAN subnet">' in page

    form = {"interface": "wan", "protocol": "tcp", "dstport": "8443", "csrf_token": csrf}
    r = client.post(f"/devices/{did}/nat", data={**form, "target": "Web_Server"}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get(f"/devices/{did}/configuration").text
    assert "There is no alias Web_Server on this firewall (did you mean Web_Servers?)" in page
    assert not db.scalars(select(Task).where(Task.type == TaskType.nat_add)).all()
    client.post(f"/devices/{did}/nat", data={**form, "target": "Web_Servers", "src": "Office"})
    add = db.scalar(select(Task).where(Task.type == TaskType.nat_add))
    assert add.payload["rule"]["target"] == "Web_Servers"

    # The API checks the same way.
    _, key = apiops.create_key(db, "op", Role.operator, "admin", None)
    db.commit()
    r = client.post(f"/api/v1/firewalls/{did}/nat", json={"port": "80", "target": "web_servers"},
                    headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 400 and "did you mean Web_Servers" in r.json()["detail"]


def test_configurations_offer_aliases_from_configurations_and_firewalls(client, db, agent):
    creds = enroll(agent, make_key(db))
    agent.post("/api/agent/v1/backups", content=gzip.compress(CONFIG), headers=auth(creds["token"]))
    db.add(Policy(name="Shared", type=PolicyType.aliases, content={"aliases": [
        {"name": "Cameras", "type": "host", "address": ["192.168.1.50"], "descr": "NVRs"}]}))
    db.commit()
    csrf = login(client)
    page = client.get("/configurations/new?type=port_forward").text
    assert '<option value="Cameras" label="host alias, configuration Shared: NVRs">' in page
    assert '<option value="Web_Servers" label="host alias, on 1 firewall: Front end">' in page
    base = {"csrf_token": csrf, "type": "port_forward", "n_row": ["1"], "n_interface": ["wan"],
            "n_protocol": ["tcp"], "n_src": [""], "n_dst": [""], "n_dstport": ["443"], "n_localport": [""],
            "n_descr": ["x"]}
    r = client.post("/configurations", data={**base, "name": "Typo", "n_target": ["Camera"]})
    assert r.status_code == 400 and "There is no alias Camera on any firewall or in an alias configuration" in r.text
    assert "did you mean Cameras" in r.text
    r = client.post("/configurations", data={**base, "name": "Good", "n_target": ["Cameras"]}, follow_redirects=False)
    assert r.status_code == 303
    rules = {"csrf_token": csrf, "type": "firewall_rules", "name": "Rules", "r_row": ["1"], "r_interface": ["lan"],
             "r_type": ["pass"], "r_ipprotocol": ["inet"], "r_protocol": ["tcp"], "r_src": ["Ofice"],
             "r_srcport": [""], "r_dst": [""], "r_dstport": [""], "r_descr": [""]}
    r = client.post("/configurations", data=rules)
    assert r.status_code == 400 and "did you mean Office" in r.text
    assert 'list="pick-endpoint"' in client.get("/configurations/new?type=firewall_rules").text
    assert csrf_from(page)
