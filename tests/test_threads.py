"""Sessions opened and used by many threads at once."""

import json
import socket
import subprocess
import sys
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import pytest
from servers import host

import camoureq
from camoureq import _transport

# Runs in a process of its own, because the race is over a version's first session: every version is first
# opened by several threads at once. Registering its preset is made slow, so that every thread arrives
# while the first is still at it.
FIRST_SESSIONS = """
import json, sys, threading, time
import camoureq
from camoureq._transport import client

register = client.load_preset_from_json
client.load_preset_from_json = lambda preset: (time.sleep(0.2), register(preset))[1]
versions = [*camoureq.BROWSERS, None] * 8
ready, outcomes = threading.Barrier(len(versions)), []

def first(version):
    ready.wait()
    try:
        with camoureq.Session(proxy=sys.argv[1], browser=version) as s:
            outcomes.append(str(s.get("http://open.shop.example/").status_code))
    except BaseException as e:
        outcomes.append(repr(e))

threads = [threading.Thread(target=first, args=(v,)) for v in versions]
[t.start() for t in threads]
[t.join() for t in threads]
print(json.dumps(outcomes))
"""


def test_first_sessions_can_open_on_many_threads_at_once(sites):
    out = subprocess.run([sys.executable, "-c", FIRST_SESSIONS, sites.proxy], check=True, stdout=subprocess.PIPE)
    assert Counter(json.loads(out.stdout)) == {"200": 8 * (len(camoureq.BROWSERS) + 1)}


def test_sessions_sharing_a_cache_can_solve_the_same_site_at_once(sites, solver):
    cache, ready = camoureq.ClearanceCache(), threading.Barrier(8)

    def visit(_):
        with camoureq.Session(proxy=sites.proxy, solver=solver, cache=cache) as s:
            ready.wait()
            return s.get(f"http://{host('cloudflare')}/")

    with ThreadPoolExecutor(8) as pool:
        assert [(r.status_code, r.solved) for r in pool.map(visit, range(8))] == [(200, True)] * 8


def test_closing_a_session_during_its_request_raises_a_camoureq_error():
    with socket.create_server(("127.0.0.1", 0)) as silent:
        s = camoureq.Session(timeout=1)

        def close_once_connected():
            silent.accept()
            s.close()

        closing = threading.Thread(target=close_once_connected)
        closing.start()
        with pytest.raises(camoureq.RequestError):
            s.get(f"http://127.0.0.1:{silent.getsockname()[1]}/")
        closing.join()


def test_the_transport_s_own_error_is_a_camoureq_error():
    assert issubclass(_transport.client.HTTPCloakError, camoureq.CamoureqError)
