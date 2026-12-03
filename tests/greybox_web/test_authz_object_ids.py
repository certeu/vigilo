"""Which URL paths name one object, so the object-level access check tests them."""
from __future__ import annotations

import pytest

from src.greybox_web.tools.authz import looks_like_object


@pytest.mark.parametrize("path", [
    "/api/notes/7", "/users/9f3c1b2e", "/api/items/123e4567-e89b-12d3-a456-426614174000",
    # prefixed ids, common in real APIs
    "/api/documents/d-b2981a", "/api/documents/doc-42", "/orders/ord_8f2a1c",
    "/api/projects/prj-0a1b2c3d",
])
def test_object_paths(path):
    assert looks_like_object(path)


@pytest.mark.parametrize("path", [
    "/login", "/api/notes", "/api/items/abc", "/auth/sign-in", "/items/re-add",
    "/docs/page-2", "/api/projects/p-1", "/blog/cafe-babe", "/7",
])
def test_pages_and_collections(path):
    assert not looks_like_object(path)
