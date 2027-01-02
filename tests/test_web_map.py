from nordility.web import INDEX_HTML


def test_map_repeats_the_route_on_every_world_copy() -> None:
    assert "drawnWorlds" in INDEX_HTML
    assert 'map.on("move", drawWorlds)' in INDEX_HTML


def test_map_labels_are_layers_of_their_own() -> None:
    # Leaflet holds back a bound tooltip while the map is being dragged.
    assert "L.tooltip({permanent: true" in INDEX_HTML
    assert "bindTooltip" not in INDEX_HTML
