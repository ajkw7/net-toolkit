"""Tests for `open_link`'s establish-timeout watchdog. `RNS.Link` mutates
`link.status` from its own networking thread with no lock of its own, so
the watchdog must not decide whether to tear down a link from a raw,
unsynchronized read of it — see link.py's `_state_lock`/`_established`
for the fix this guards against regressing.
"""

from unittest import mock

from rns_bridge import link as link_mod


class FakeLink:
    """Captures the callbacks `open_link` registers, so tests can invoke
    them directly without a real RNS.Link doing real networking."""

    def __init__(self):
        self.established_cb = None
        self.closed_cb = None
        self.torn_down = False

    def set_link_established_callback(self, cb):
        self.established_cb = cb

    def set_link_closed_callback(self, cb):
        self.closed_cb = cb

    def teardown(self):
        self.torn_down = True


class CapturedTimer:
    """Stands in for `threading.Timer`: captures the watchdog function
    instead of actually waiting, so the test decides exactly when it
    fires relative to establishment."""

    def __init__(self, interval, function):
        self.function = function

    def start(self):
        pass

    def fire(self):
        self.function()


def _open_link_with_fake_rns(fake_link, timer_holder):
    def _make_timer(interval, function):
        timer = CapturedTimer(interval, function)
        timer_holder.append(timer)
        return timer

    with mock.patch.object(link_mod.RNS.Identity, "recall", return_value=object()), \
            mock.patch.object(link_mod.RNS, "Destination", return_value=object()), \
            mock.patch.object(link_mod.RNS, "Link", return_value=fake_link), \
            mock.patch.object(link_mod.threading, "Timer", side_effect=_make_timer):
        return link_mod.open_link(
            "aa" * 16,
            on_established=lambda established_link: None,
            on_closed=lambda closed_link: None,
            register=lambda established_link: "link_1",
            timeout=30,
        )


def test_watchdog_does_not_tear_down_a_link_that_established_first():
    fake_link = FakeLink()
    timers = []
    _open_link_with_fake_rns(fake_link, timers)

    # Establishment happens (RNS invokes our wrapped callback) before the
    # watchdog ever runs — the race a raw, unsynchronized read of
    # `link.status` could lose (see link.py's `_state_lock`).
    fake_link.established_cb(fake_link)
    timers[0].fire()

    assert not fake_link.torn_down, (
        "the watchdog tore down a link that had already established"
    )


def test_watchdog_tears_down_a_link_that_never_established():
    fake_link = FakeLink()
    timers = []
    _open_link_with_fake_rns(fake_link, timers)

    timers[0].fire()

    assert fake_link.torn_down


def test_established_callback_still_runs_after_marking_established():
    fake_link = FakeLink()
    timers = []
    calls = []

    def _make_timer(interval, function):
        timer = CapturedTimer(interval, function)
        timers.append(timer)
        return timer

    with mock.patch.object(link_mod.RNS.Identity, "recall", return_value=object()), \
            mock.patch.object(link_mod.RNS, "Destination", return_value=object()), \
            mock.patch.object(link_mod.RNS, "Link", return_value=fake_link), \
            mock.patch.object(link_mod.threading, "Timer", side_effect=_make_timer):
        link_mod.open_link(
            "aa" * 16,
            on_established=lambda established_link: calls.append(established_link),
            on_closed=lambda closed_link: None,
            register=lambda established_link: "link_1",
            timeout=30,
        )

    fake_link.established_cb(fake_link)

    assert calls == [fake_link]
