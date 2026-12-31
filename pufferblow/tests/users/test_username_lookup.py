"""Whether a username is taken."""

from pufferblow.core.bootstrap import api_initializer


def test_username_exists(client):
    database = api_initializer.database_handler
    api_initializer.user_manager.sign_up(username="Robin", password="long-enough")

    assert database.username_exists("Robin")
    assert not database.username_exists("robin")
    assert database.username_exists("robin", ignore_case=True)
    assert not database.username_exists("nobody", ignore_case=True)
