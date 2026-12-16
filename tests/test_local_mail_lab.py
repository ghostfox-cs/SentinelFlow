import pytest
from pydantic import ValidationError

from sentinelflow.mail_lab import Composition


def test_simulated_recipient_limits():
    names = [f"person-{n}" for n in range(20)]
    assert len(Composition(subject="demo", body="example", recipients=names).recipients) == 20
    for invalid in ([], ["a", "a"], names + ["extra"]):
        with pytest.raises(ValidationError):
            Composition(subject="demo", body="example", recipients=invalid)
