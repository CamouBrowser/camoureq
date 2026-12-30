import pytest
from servers import FakeCaptchaKraken, Sites


@pytest.fixture
def sites():
    s = Sites()
    yield s
    s.close()


@pytest.fixture
def ck():
    c = FakeCaptchaKraken()
    yield c
    c.close()


@pytest.fixture
def solver(ck):
    import camoureq

    return camoureq.CaptchaKraken(key="ck_live_test", api_url=ck.url, poll_interval=0.01)
