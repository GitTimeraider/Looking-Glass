import pytest

from lookingglass import ai_models, ai_subscription


@pytest.fixture(autouse=True)
def no_gateway_usage_calls():
    """The subscription usage is asked from the AI address at most every few minutes: mark it as just asked, so no
    test reaches out to the network by accident (tests of it pass force=True with a mocked transport)."""
    ai_subscription.reset(quiet=True)
    yield
    # the AI connections and models a test read from the database: not for the next test
    ai_models._conns, ai_models._models, ai_models._loaded = [], [], False
