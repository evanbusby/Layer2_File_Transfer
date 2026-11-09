from l2ft.node import Node

from .conftest import wait_for


def test_discovery_and_expiry(medium):
    a = Node(medium.radio("02:00:00:00:00:01"), "alice").start()
    b = Node(medium.radio("02:00:00:00:00:02"), "bob").start()
    assert wait_for(lambda: "02:00:00:00:00:02" in a.peers)
    assert a.call(lambda: a.find_peer("Bob").mac) == "02:00:00:00:00:02"
    b.stop()                                   # bob goes silent...
    assert wait_for(lambda: not a.peers)       # ...and expires
    a.stop()
