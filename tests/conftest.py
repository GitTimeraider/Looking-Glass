import time

import pytest

from lookingglass import ai_subscription


@pytest.fixture(autouse=True)
def no_gateway_usage_calls():
    """The subscription usage is asked from the AI address at most every few minutes: mark it as just asked, so no
    test reaches out to the network by accident (tests of it pass force=True with a mocked transport)."""
    ai_subscription._polled_at = time.monotonic()
    ai_subscription._poll_error = ""
    ai_subscription._gateway = False
    ai_subscription._pending = None
    yield
