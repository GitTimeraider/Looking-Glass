"""Tags, the ATT&CK mapping, export and the feature settings."""
import pytest

from lookingglass import alert_filters as af
from lookingglass import app_config, feature_config, mitre
from lookingglass.config import Settings
from lookingglass.web import feature_routes


def test_tags_are_cleaned_and_matched():
    assert af.clean_tags("Kids,  IoT ,kids") == ["kids", "iot"] or af.clean_tags("Kids,  IoT ,kids") == ["iot", "kids"]
    f = af.clean({"name": "x", "tags": "iot", "action": "suppress"})
    assert f["tags"] and list(f)[-1] == "tags"
    assert af.matches(f, "port_scan", "low", "t", "", None, None, tags=["iot"])
    assert not af.matches(f, "port_scan", "low", "t", "", None, None, tags=["kids"])
    assert af.alert_tags({"tags": ["a"]}) == ["a"] and af.alert_tags(None) == []


def test_every_mapped_rule_exists_and_tactics_are_known():
    assert set(mitre.RULES) <= af.RULE_NAMES
    assert {t for techs in mitre.RULES.values() for _, _, t in techs} <= mitre.TACTIC_KEYS


def test_mitre_overrides_and_matrix():
    over = "beaconing = T1071.001, T1552@credential-access\nnew_device ="
    feature_config.validate("mitre_overrides", over)
    m = mitre.mapping(over)
    assert m["new_device"] == [] and m["beaconing"][1] == ("T1552", "T1552", "credential-access")
    with pytest.raises(ValueError):
        feature_config.validate("mitre_overrides", "beaconing = nonsense")
    out = mitre.matrix([{"rule": "brute_force", "severity": "high", "status": "open", "n": 3},
                        {"rule": "custom_rule", "severity": "low", "status": "closed", "n": 1,
                         "data": {"mitre": "T1005 Data from Local System @ collection"}},
                        {"rule": "backup_failed", "severity": "low", "status": "open", "n": 1}])
    by = {t["key"]: t for t in out["tactics"]}
    assert by["credential-access"]["alerts"] == 3 and by["collection"]["techniques"][0]["id"] == "T1005"
    assert out["unmapped"] == ["backup_failed"]


def test_csv_export_is_safe_for_spreadsheets():
    s = Settings(export_csv_delimiter="semicolon", export_csv_bom=False)
    text = feature_routes.Csv(s).text(["a", "b"], [{"a": "=1+1", "b": ["x", "y"]}, {"a": "-5", "b": None}])
    assert text.splitlines() == ["a;b", "'=1+1;\"[\"\"x\"\",\"\"y\"\"]\"", "-5;"]


def test_feature_settings_are_complete():
    s = Settings()
    for d in feature_config.FIELDS:
        assert hasattr(s, d["key"]) and d["group"] in app_config.GROUPS
    assert feature_config.hour_allowed(23, feature_config.parse_hours("22-2")) and not feature_config.hour_allowed(3, [(22, 2)])
    m = feature_config.device_matcher("192.168.1.0/24, tag:iot, aa:bb:cc:00:00:01")
    assert m(["192.168.1.5"]) and m([], None, ["IoT"]) and m([], "AA:BB:CC:00:00:01") and not m(["10.0.0.1"], "x", ["kids"])
