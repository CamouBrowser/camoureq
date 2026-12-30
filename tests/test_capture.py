"""What real devices must agree with in a recording."""

import copy

import pytest
from browserforge import Generator

from camoureq import BROWSERS
from camoureq.profiles import capture
from scripts.capture_browsers import Disagreement, check


@pytest.fixture(scope="module")
def generator():
    return Generator()


@pytest.mark.parametrize("name", BROWSERS)
def test_every_capture_agrees_with_real_devices(generator, name):
    browser, version = name.split("-")
    on_real_devices = {v for v, _ in generator.trace("client.browserVersion", browser=browser, device="desktop")}
    compared = check(capture(name), generator)
    assert bool(compared) == (int(version.split(".")[0]) in on_real_devices)


def test_a_capture_real_devices_disagree_with_is_refused_with_both_values(generator):
    cap = copy.deepcopy(capture("firefox-162.0.2"))
    cap["http2"]["akamai"] = "1:4096;2:0;4:32768;5:16384|12517377|0|m,p,a,s"
    with pytest.raises(Disagreement) as e:
        check(cap, generator)
    pseudo = ":method,:path,:authority,:scheme"
    assert str(e.value).splitlines()[1:] == [
        "network.http2",
        f"  captured:     1:4096;2:0;4:32768;5:16384|12517377|0|{pseudo}",
        f"  real devices: 1:65536;2:0;4:131072;5:16384|12517377|0|{pseudo}",
    ]
