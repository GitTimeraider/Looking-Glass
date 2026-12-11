"""World map (web/infra_routes.py)."""
import json
import pathlib


from lookingglass.config import Settings
from lookingglass.web import infra_routes


def test_world_map_file_and_views():
    world = json.loads((pathlib.Path(infra_routes.__file__).parent / "static" / "world.json").read_text())
    c = world["countries"]
    assert len(c) > 200 and c["NL"]["n"] == "Netherlands" and c["NL"]["d"].startswith("M")
    assert "d" not in c["SG"] and len(c["SG"]["c"]) == 2  # too small to draw: a dot
    assert "AQ" not in c
    for cc, v in c.items():
        assert len(cc) == 2 and 0 <= v["c"][0] <= world["w"] and 0 <= v["c"][1] <= world["h"]
    assert Settings().geo_default_view in infra_routes.GEO_VIEWS
    from lookingglass import feature_config
    field = next(f for f in feature_config.FIELDS if f["key"] == "geo_default_view")
    assert set(field["choices"]) == set(infra_routes.GEO_VIEWS)
