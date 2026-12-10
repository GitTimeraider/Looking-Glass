"""ATT&CK: which techniques one alert points at, and that a box of the matrix and its alert filter agree."""
from lookingglass import alert_filters as af
from lookingglass import drift, mitre
from lookingglass.config import Settings
from lookingglass.parsers.common import is_internal_ip


def ids(techs):
    return {(t[0], t[2]) for t in techs}


def test_scan_is_reconnaissance_from_outside_and_discovery_from_inside():
    for rule, inside in (("port_scan", "T1046"), ("host_sweep", "T1018"), ("slow_scan", "T1046")):
        assert ids(mitre.techniques(rule, None, "", "192.168.1.5", is_internal_ip)) == {(inside, "discovery")}
        out = ids(mitre.techniques(rule, None, "", "8.8.8.8", is_internal_ip))
        assert len(out) == 1 and next(iter(out))[1] == "reconnaissance"
        assert len(mitre.techniques(rule)) == 2  # no source address known: both


def test_container_change_is_escape_only_when_it_gives_host_access():
    s = Settings()
    base = {"privileged": False, "capabilities": [], "ports": [], "mounts": [], "network": "network=bridge", "user": "",
            "security options": [], "environment": {}, "image": "a", "image_id": "1"}
    tech = lambda new: ids(mitre.techniques("container_drift", {"changes": drift.compare(base, {**base, **new}, s)}))  # noqa: E731
    plain = ("T1610", "defense-evasion")
    escape = ("T1611", "privilege-escalation")
    assert tech({"ports": ["8080/tcp"]}) == {plain}
    assert tech({"privileged": True}) == {plain, escape}
    assert tech({"capabilities": ["SYS_ADMIN"]}) == {plain, escape}
    assert tech({"capabilities": ["NET_ADMIN"]}) == {plain}
    assert tech({"mounts": ["/var/run/docker.sock:/var/run/docker.sock"]}) == {plain, escape}
    assert tech({"mounts": ["/mnt/user/media:/media"]}) == {plain}
    assert tech({"network": "network=host"}) == {plain, escape}
    assert tech({"security options": ["seccomp=unconfined"]}) == {plain, escape}
    assert tech({"image": "b", "image_id": "2"}) == {plain, ("T1525", "persistence")}
    # alerts stored before a change carried the flag: read from the text; a high base severity alone is no escape
    old = lambda *ch: ids(mitre.techniques("container_drift", {"changes": list(ch)}))  # noqa: E731
    assert escape in old({"what": "privileged", "text": "now runs privileged (full access to the host)", "severity": "high"})
    assert escape not in old({"what": "privileged", "text": "no longer runs privileged", "severity": "info"})
    assert escape not in old({"what": "mounts", "text": "new host folders: /mnt/user/media:/media", "severity": "high"})
    assert escape in old({"what": "mounts", "text": "new host folders: /mnt/user:/x - sensitive: /mnt/user:/x", "severity": "high"})
    assert escape not in old({"what": "network", "text": "network changed: network=host → network=bridge", "severity": "medium"})
    assert escape in old({"what": "network", "text": "network changed: network=bridge → network=host", "severity": "high"})
    assert ids(mitre.techniques("container_drift", {})) == {plain}


def test_own_mapping_and_custom_rules_are_taken_as_written():
    over = "container_drift = T1611\nport_scan ="
    assert ids(mitre.techniques("container_drift", {"changes": []}, over)) == {("T1611", "privilege-escalation")}
    assert mitre.techniques("port_scan", None, over, "8.8.8.8", is_internal_ip) == []
    assert ids(mitre.techniques("custom_rule", {"mitre": "T1110.003@credential-access"})) == {("T1110.003", "credential-access")}
    assert mitre.techniques("custom_rule", {"mitre": "nonsense"}) == [] and mitre.techniques("custom_rule", {}) == []


def test_every_box_lists_exactly_its_alerts():
    """What the alerts page shows for a box (candidate_rules + alert_matches) is what the matrix counted in it."""
    alerts = [{"id": i, "rule": r, "severity": "low", "status": "open", "n": 1, "src_ip": ip, "data": d}
              for i, (r, ip, d) in enumerate(
                  [(r, ip, {}) for r in sorted(af.RULE_NAMES) for ip in ("192.168.1.5", "8.8.8.8", None)] +
                  [("container_drift", None, {"changes": [{"what": "privileged", "text": "now runs privileged", "host": True}]}),
                   ("container_drift", None, {"changes": [{"what": "image", "text": "runs another image"}]}),
                   ("custom_rule", None, {"rule_name": "A", "mitre": "T1071"}),
                   ("custom_rule", None, {"rule_name": "B", "mitre": "T1110.003@credential-access"})])]
    for over in ("", "brute_force = T1110.003, T1552@credential-access\nweb_attack ="):
        m = mitre.matrix(alerts, over, af.RULE_LABELS, is_internal_ip)
        seen = 0
        for t in m["tactics"]:
            for c in t["techniques"]:
                can = mitre.candidate_rules(c["id"], t["key"], over)
                got = [a for a in alerts if a["rule"] in can and mitre.alert_matches(a, c["id"], t["key"], over, is_internal_ip)]
                assert len(got) == c["alerts"], (t["key"], c["id"])
                assert sum(r["alerts"] for r in c["rules"]) == c["alerts"]
                for r in c["rules"]:
                    assert len([a for a in got if a["rule"] == r["rule"] and
                                (not r["custom"] or a["data"].get("rule_name") == r["custom"])]) == r["alerts"]
                seen += c["alerts"]
        assert seen > 60
        assert not (set(m["unmapped"]) & set(mitre.mapping(over)) - {r for r, v in mitre.mapping(over).items() if not v})
