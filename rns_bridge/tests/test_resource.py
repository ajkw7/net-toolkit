"""Tests for `listen_for_incoming`'s exception-safety wrapping around the
callbacks it registers on a `Link`."""

from rns_bridge import resource


class FakeResource:
    def __init__(self):
        self.status = "complete"

    def get_progress(self):
        return 1.0


class FakeLink:
    """Captures the callbacks `listen_for_incoming` registers, so tests can
    invoke them directly without a real RNS.Link."""

    def __init__(self):
        self.callbacks = {}

    def set_resource_strategy(self, strategy):
        pass

    def set_resource_callback(self, cb):
        self.callbacks["advertised"] = cb

    def set_resource_started_callback(self, cb):
        self.callbacks["started"] = cb

    def set_resource_concluded_callback(self, cb):
        self.callbacks["concluded"] = cb


def test_advertised_callback_fails_closed_on_an_unhandled_exception():
    link = FakeLink()
    resource.listen_for_incoming(
        link,
        on_advertised=lambda adv: (_ for _ in ()).throw(ValueError("boom")),
        on_started=lambda r: None,
        on_progress=lambda r, f: None,
        on_concluded=lambda r: None,
    )

    accepted = link.callbacks["advertised"](object())

    assert accepted is False


def test_advertised_callback_passes_through_a_real_decision():
    link = FakeLink()
    resource.listen_for_incoming(
        link,
        on_advertised=lambda adv: adv == "expected",
        on_started=lambda r: None,
        on_progress=lambda r, f: None,
        on_concluded=lambda r: None,
    )

    assert link.callbacks["advertised"]("expected") is True
    assert link.callbacks["advertised"]("other") is False


def test_concluded_callback_does_not_propagate_an_unhandled_exception():
    link = FakeLink()
    resource.listen_for_incoming(
        link,
        on_advertised=lambda adv: True,
        on_started=lambda r: None,
        on_progress=lambda r, f: None,
        on_concluded=lambda r: (_ for _ in ()).throw(RuntimeError("write failed")),
    )

    link.callbacks["concluded"](FakeResource())  # must not raise


def test_concluded_callback_runs_progress_before_concluded_even_if_concluded_raises():
    calls = []
    link = FakeLink()
    resource.listen_for_incoming(
        link,
        on_advertised=lambda adv: True,
        on_started=lambda r: None,
        on_progress=lambda r, f: calls.append(("progress", f)),
        on_concluded=lambda r: (_ for _ in ()).throw(RuntimeError("boom")),
    )

    link.callbacks["concluded"](FakeResource())

    assert calls == [("progress", 1.0)]
