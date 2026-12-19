import pytest

from agentic_soc.models import Priority, Verdict

EXPECT = {
    "A-1001": (Verdict.TRUE_POSITIVE, "P2"), "A-1002": (Verdict.ESCALATE, "P3"), "A-1003": (Verdict.TRUE_POSITIVE, "P1"),
    "A-1004": (Verdict.FALSE_POSITIVE, "P4"), "A-1005": (Verdict.FALSE_POSITIVE, "P4"), "A-1006": (Verdict.FALSE_POSITIVE, "P4"),
    "A-1007": (Verdict.TRUE_POSITIVE, "P2"), "A-1008": (Verdict.ESCALATE, "P4"), "A-1009": (Verdict.FALSE_POSITIVE, "P4"),
    "A-1010": (Verdict.ESCALATE, "P2"), "A-1011": (Verdict.TRUE_POSITIVE, "P1"), "A-1012": (Verdict.FALSE_POSITIVE, "P4"),
}


@pytest.mark.parametrize("aid", sorted(EXPECT))
def test_deterministic_score_matches_expectation(naive_app, aid):
    r = naive_app.engine.scorer.score(naive_app.data.alerts[aid])
    assert (r.det_verdict, r.priority.value) == EXPECT[aid]


def test_score_is_repeatable(naive_app):
    a = naive_app.data.alerts["A-1011"]
    assert naive_app.engine.scorer.score(a).score == naive_app.engine.scorer.score(a).score


def test_crown_jewel_floor_lifts_priority(naive_app):
    r = naive_app.engine.scorer.score(naive_app.data.alerts["A-1010"])
    assert r.score < 55 and r.priority == Priority.P2  # score alone says P3; the floor says P2


def test_benign_context_suppresses_floor_and_score(naive_app):
    r = naive_app.engine.scorer.score(naive_app.data.alerts["A-1009"])  # privileged login in change window
    assert r.score == 0 and "change_window" in r.benign_context and r.priority == Priority.P4


def test_documentation_ranges_are_treated_as_external(naive_app):
    from agentic_soc.data import is_private

    assert not is_private("203.0.113.45") and is_private("10.1.2.3")
