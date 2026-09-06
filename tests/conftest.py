import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from stub_smsc import StubSMSC, bound_client  # noqa: E402


@pytest.fixture
def stub():
    with StubSMSC() as s:
        yield s


@pytest.fixture
def client(stub):
    c, thread = bound_client(stub)
    yield c
    c.stop_keepalive()
    c.close()
    thread.join(timeout=2)
