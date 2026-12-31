import os
import uuid
from dataclasses import dataclass

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from pufferblow.api.api import api
from pufferblow.core.bootstrap import api_initializer
from pufferblow.core.cache.memcache import get_cache, get_local_cache
from pufferblow.core.config.config_model import Config
from pufferblow.tests import postgres

# So that no key file is made in the home directory of whoever runs the tests.
os.environ.setdefault("PUFFERBLOW_SEARCH_KEY", "search-key-for-tests")

# Middlewares


@pytest.fixture(autouse=True)
def _fresh_middleware_stack():
    """Rebuild the ASGI middleware stack for every test.

    The in-process rate limiter keeps its per-IP counters on the middleware instance, and Starlette caches
    that instance on the app. Without this, requests made by earlier tests count against later ones, so the
    suite only passed in one particular file order. Clearing the cached stack gives each test a clean limiter.
    """
    api.middleware_stack = None
    yield


@pytest.fixture(autouse=True)
def _no_background_health_sampling(monkeypatch):
    """Keep the once-a-minute health sampler from running during tests.

    It fires one check the moment the app starts, in a thread, and that check can open an incident ("Trouble
    with voice": the harness has no media-sfu) in the middle of a test that is counting incidents. Tests that
    cover the sampler call ``monitor.sample`` / ``health_sampling`` themselves.
    """
    import contextlib

    @contextlib.asynccontextmanager
    async def _idle(*_args, **_kwargs):
        yield

    monkeypatch.setattr("pufferblow.api.api.health_sampling", _idle)
    # Queued deliveries stay queued unless a test runs the queue itself.
    monkeypatch.setattr("pufferblow.api.api.delivery_worker", _idle)


@pytest.fixture(autouse=True)
def _cheap_password_hashing(monkeypatch):
    """Tests sign up many people; a digest carries its own cost, so a low one verifies like any other."""
    monkeypatch.setattr("pufferblow.core.security.password_digest._N", 2**10)
    monkeypatch.setattr("pufferblow.core.security.password_digest._P", 1)


@pytest.fixture(scope="session")
def schema_template() -> str:
    """A database with every table, built once; each test gets a copy of it."""
    uri = postgres.create_database(keep=True)
    api_initializer.load_objects(database_uri=uri)
    api_initializer.database_handler.database_engine.dispose()
    yield uri
    postgres.drop_database(uri)


@pytest.fixture(autouse=True)
def _test_databases():
    """Drop the databases a test made, and empty the cache, which would otherwise answer for the next one."""
    yield
    handler = getattr(api_initializer, "database_handler", None)
    engine = getattr(handler, "database_engine", None)
    if engine is not None:
        engine.dispose()
    postgres.drop_databases()
    empty_cache()


def empty_cache() -> None:
    """Forget everything in memcached and in this process."""
    get_local_cache().clear()
    get_cache(api_initializer.config or Config()).flush()


@pytest.fixture
def database_uri(schema_template) -> str:
    """A new database with every table and no rows."""
    return postgres.create_database(template=schema_template)


@pytest.fixture
def blank_engine():
    """A database with nothing in it, for trying an upgrade step on tables as they used to be."""
    engine = sa.create_engine(postgres.create_database())
    yield engine
    engine.dispose()


@pytest.fixture
def client(database_uri):
    """Test client with isolated database per test."""
    api_initializer.load_objects(database_uri=database_uri)

    # Ensure server exists for tests
    if not api_initializer.server_manager.check_server_exists():
        api_initializer.server_manager.create_server(
            server_name="Test Server",
            server_welcome_message="Welcome to the test server!",
        )

    with TestClient(api) as test_client:
        yield test_client


@dataclass
class Account:
    """A signed-up user, as the tests need to refer to them."""

    username: str
    password: str
    auth_token: str
    refresh_token: str
    user_id: str


@pytest.fixture
def make_account(client: TestClient):
    """Sign up a fresh user. Every test has its own database, so tests make the accounts they use."""

    def _make(prefix: str = "user", password: str = "12345678") -> Account:
        username = f"{prefix}_{uuid.uuid4().hex[:8]}"
        response = client.post(
            "/api/v1/users/signup", json={"username": username, "password": password}
        )
        assert response.status_code == 201, response.text
        tokens = response.json()
        profile = client.post(
            "/api/v1/users/profile", json={"auth_token": tokens["auth_token"]}
        )
        assert profile.status_code == 200, profile.text
        return Account(
            username,
            password,
            tokens["auth_token"],
            tokens["refresh_token"],
            profile.json()["user_data"]["user_id"],
        )

    return _make


@pytest.fixture
def account(make_account) -> Account:
    return make_account()


# Global storage class
class ValueStorage:
    """
    Value storage class for sharing constants across tests cases
    """

    username: str = "user1"
    password: str = "12345678"
    new_username: str = "new_user1"
    new_password: str = "123456789"
    auth_token: str | None = None
    moke_auth_token: str = (
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.apo0widnjtr456yjabmtoa02pgh6547heydbnh1ph"
    )
    moke_user_id: str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    bad_formated_auth_token: str = "abcd"
