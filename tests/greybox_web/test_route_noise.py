"""Noise kept out of the surface: JavaScript string scraps that start with "/" are not
routes, and framework query parameters are not application inputs."""
import pytest

from src.greybox_web import jsintel
from src.greybox_web.graph import is_framework_param


@pytest.mark.parametrize("path", [
    "/&", "/$", "/g,", "/a/b", "/a/i", "/g",
    "/_head", "/_index", "/_tree", "/_not-found", "/_next", "/_next/image",
])
def test_bundle_scraps_are_not_routes(path):
    assert not jsintel.is_route_shaped(path)


@pytest.mark.parametrize("path", [
    "/", "/api/notes", "/api/notes/{id}", "/api/v1/users/:id", "/notebooks",
    "/_next/data/abc123/index.json", "/v1", "/search?q=x&page=2", "/me",
])
def test_real_routes_still_pass(path):
    assert jsintel.is_route_shaped(path)


def test_extract_skips_scraps_but_keeps_api_calls():
    js = 'var r="/&",s="/$",t="/a/b";fetch("/api/notes/"+id);const u="/_tree";'
    paths = jsintel.extract(js).paths()
    assert any(p.startswith("/api/notes") for p in paths)
    assert not {"/&", "/$", "/a/b", "/_tree"} & set(paths)


def test_framework_query_params():
    assert is_framework_param("query", "_rsc")
    assert not is_framework_param("query", "q")
    assert not is_framework_param("form", "_rsc")
