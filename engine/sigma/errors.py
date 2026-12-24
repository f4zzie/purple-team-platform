from __future__ import annotations


class SigmaError(ValueError):
    """The rule is invalid."""

    code = "sigma_invalid"


class UnsupportedSigma(SigmaError):
    """The rule is (or may be) valid Sigma, but uses a construct this evaluator does not implement.

    It is always raised at import time, so an unsupported rule can never look like a rule that
    "did not match".
    """

    code = "sigma_unsupported"
