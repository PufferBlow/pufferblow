"""An instance that names its web client's origin still answers the desktop app."""

import pytest
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from pufferblow.api.api import allowed_origins


@pytest.mark.parametrize(
    "origin, let_in",
    [
        ("https://chat.example", True),
        ("app://pufferblow", True),
        ("https://elsewhere.example", False),
    ],
)
def test_who_may_call_when_one_origin_is_listed(origin: str, let_in: bool):
    app = FastAPI()
    app.add_middleware(
        CORSMiddleware, allow_origins=allowed_origins(["https://chat.example"])
    )

    answer = TestClient(app).get("/", headers={"Origin": origin})

    assert (answer.headers.get("access-control-allow-origin") == origin) is let_in
