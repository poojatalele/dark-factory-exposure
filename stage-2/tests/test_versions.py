"""Orders and syntax of the four ecosystems."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure.versions import parse

ASCENDING = {
    "plain": ["0.0.0", "1.9.0", "1.10.0"],
    "wren": ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-2",
             "1.0.0-11", "1.0.0", "1.0.1"],
    "heron": ["1.0.dev0", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1!0.3"],
    "crane": ["1.0~rc1", "1.0", "1.0-1", "1.0a", "1.0.", "1.0.1", "1.0+dfsg", "1.10",
              "1:0.1"],
}
SAME = [("wren", "1.4.0+a", "1.4.0"), ("heron", "2", "2.0.0"), ("heron", "0!1.0", "1.0"),
        ("crane", "1.02", "1.2"), ("crane", "0:1.2-0", "1.2"), ("crane", "1.0a", "1.0a0")]
INVALID = {
    "plain": ["1.0", "01.0.0", "1.0.0 ", "1000000000.0.0"],
    "wren": ["1.0", "1.0.0-01", "1.0.0-", "1.0.0+a..b", "1.0.0-1234567890"],
    "heron": ["1.0.0.0.0.0", "1.0rc", "1.0-rc1", "1.0.post1.dev0", "01!1.0"],
    "crane": ["a1", "1-2-3", "1:", "1.1234567890", "01:1"],
}


class VersionTest(unittest.TestCase):
    def test_order(self):
        for ecosystem, texts in ASCENDING.items():
            keys = [parse(ecosystem, text) for text in texts]
            for position, (low, high) in enumerate(zip(keys, keys[1:])):
                self.assertLess(low, high, (ecosystem, texts[position], texts[position + 1]))

    def test_same_version_written_differently(self):
        for ecosystem, first, second in SAME:
            self.assertEqual(parse(ecosystem, first), parse(ecosystem, second), (first, second))
            self.assertEqual(hash(parse(ecosystem, first)), hash(parse(ecosystem, second)))

    def test_invalid_text(self):
        for ecosystem, texts in INVALID.items():
            for text in texts + ["", "1" * 65]:
                with self.assertRaises(ValueError, msg=(ecosystem, text)):
                    parse(ecosystem, text)


if __name__ == "__main__":
    unittest.main()
