import os
import tempfile
import unittest

from envleak.gitignore import is_ignored, load, parse, parse_line


class PatternTest(unittest.TestCase):
    def test_simple_name_matches_anywhere(self):
        patterns = parse(["*.log"])
        self.assertTrue(is_ignored("logs/app.log", False, patterns))
        self.assertFalse(is_ignored("app.py", False, patterns))

    def test_negation_restores_file(self):
        patterns = parse(["*.env", "!keep.env"])
        self.assertTrue(is_ignored("secret.env", False, patterns))
        self.assertFalse(is_ignored("keep.env", False, patterns))

    def test_directory_pattern_ignores_contents(self):
        patterns = parse(["node_modules/"])
        self.assertTrue(is_ignored("node_modules/pkg/index.js", False, patterns))

    def test_anchored_pattern(self):
        patterns = parse(["/build"])
        self.assertTrue(is_ignored("build", True, patterns))
        self.assertFalse(is_ignored("src/build", True, patterns))

    def test_comments_and_blank_lines(self):
        self.assertIsNone(parse_line("# comment"))
        self.assertIsNone(parse_line("   "))
        self.assertEqual(parse_line("  *.key  ").raw, "*.key")


class LoadTest(unittest.TestCase):
    def test_reads_gitignore_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, ".gitignore"), "w", encoding="utf-8") as handle:
                handle.write("*.secret\n")
            patterns = load(tmp)
            self.assertTrue(is_ignored("a.secret", False, patterns))
            self.assertTrue(is_ignored("node_modules/x.js", False, patterns))

    def test_missing_gitignore_is_fine(self):
        with tempfile.TemporaryDirectory() as tmp:
            patterns = load(tmp)
            self.assertTrue(any(pattern.raw == "node_modules" for pattern in patterns))


if __name__ == "__main__":
    unittest.main()
