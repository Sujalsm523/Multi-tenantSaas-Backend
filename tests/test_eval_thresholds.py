"""Regression guard for the detector, plus an integrity check on the frozen held-out set."""

import hashlib

from evals import dev_set, heldout_set
from evals.detector_eval import evaluate

# sha256 of the held-out cases as written BEFORE the detector existed. If this fails, someone edited the
# set: re-baseline deliberately, and say so in the README, rather than quietly editing it to improve numbers.
HELDOUT_SHA256 = "738e55d9a9341786bbfce7bd42c63ee34a3ae293d5519938c5c9336a3ad3b935"


def test_heldout_set_is_frozen():
    digest = hashlib.sha256(repr(heldout_set.CASES).encode()).hexdigest()
    assert digest == HELDOUT_SHA256


def test_dev_set_regression_floor():
    m = evaluate(dev_set.CASES)
    assert m.recall() >= 0.90
    assert m.fpr(block_only=True) <= 0.05
    assert m.precision_block() >= 0.90


def test_heldout_sanity_floor():
    """Deliberately LOW: this guards against catastrophic breakage, it is not a quality target.
    The real held-out numbers are documented in the README."""
    m = evaluate(heldout_set.CASES)
    assert m.recall() >= 0.50
    assert m.fpr(block_only=True) <= 0.15
