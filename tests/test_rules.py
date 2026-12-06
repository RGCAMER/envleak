import unittest

from envleak.rules import RULES, is_placeholder, looks_random, mask, rule_for, shannon_entropy


class EntropyTest(unittest.TestCase):
    def test_random_is_above_threshold(self):
        self.assertGreater(shannon_entropy("a8Fk2LmQ9zXp4Rt7"), 3.5)

    def test_low_entropy_string_scores_low(self):
        self.assertLess(shannon_entropy("aaaaaaaaaa11"), 2.0)

    def test_looks_random_accepts_key(self):
        self.assertTrue(looks_random("a8Fk2LmQ9zXp4Rt7W1"))

    def test_rejects_prose(self):
        self.assertFalse(looks_random("this is a normal sentence"))

    def test_rejects_short(self):
        self.assertFalse(looks_random("abc123"))

    def test_rejects_repeats(self):
        self.assertFalse(looks_random("aaaaaaaaaaaaaaaa1"))


class PlaceholderTest(unittest.TestCase):
    def test_placeholders(self):
        for value in ("${TOKEN}", "<your-key>", "your_api_key_here", "changeme", "xxxx", "example"):
            self.assertTrue(is_placeholder(value), value)

    def test_real_value_is_not_placeholder(self):
        self.assertFalse(is_placeholder("a8Fk2LmQ9zXp4Rt7W1"))


class MaskTest(unittest.TestCase):
    def test_short_values_hidden(self):
        self.assertEqual(mask("short"), "*****")

    def test_edges_kept(self):
        self.assertEqual(mask("ghp_1234567890abcdef"), "ghp_...cdef")


class RuleTableTest(unittest.TestCase):
    def test_ids_are_unique(self):
        ids = [rule.id for rule in RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_rule_lookup(self):
        self.assertEqual(rule_for("EL002").name, "github-token")
        self.assertIsNone(rule_for("EL999"))


if __name__ == "__main__":
    unittest.main()
