import difflib
import random
import string

from reccmp.difflib import SequenceMatcher


def test_verify_native_sequencematcher():
    rng = random.Random(0)

    for _ in range(500):
        a = rng.choices(string.ascii_lowercase, k=rng.randint(0, 300))
        b = rng.choices(string.ascii_lowercase, k=rng.randint(0, 300))

        expected = difflib.SequenceMatcher(None, a, b, autojunk=False)
        actual = SequenceMatcher(a, b)

        assert actual.get_opcodes() == expected.get_opcodes(), f"{a=} {b=}"
        assert actual.ratio() == expected.ratio(), f"{a=} {b=}"
