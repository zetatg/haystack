"""Tests for haystack. Run with:  python -m unittest -v"""

import contextlib
import io
import math
import string
import unittest

import haystack as hs


class PasswordTests(unittest.TestCase):
    def test_length_is_exact(self):
        for n in (hs.MIN_LENGTH, 24, 48, hs.MAX_LENGTH):
            self.assertEqual(len(hs.generate_password(n)), n)

    def test_every_class_present(self):
        for _ in range(500):
            pw = hs.generate_password(hs.MIN_LENGTH)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(c in hs.SYMBOLS for c in pw))

    def test_no_symbols_option(self):
        for _ in range(200):
            pw = hs.generate_password(20, symbols=False)
            self.assertTrue(pw.isalnum())

    def test_only_allowed_characters(self):
        allowed = set(hs.charset())
        for _ in range(200):
            self.assertTrue(set(hs.generate_password(64)) <= allowed)

    def test_no_problem_characters(self):
        for bad in "\"'\\ `":
            self.assertNotIn(bad, hs.charset())

    def test_rejects_bad_lengths(self):
        for n in (0, hs.MIN_LENGTH - 1, hs.MAX_LENGTH + 1):
            with self.assertRaises(ValueError):
                hs.generate_password(n)

    def test_outputs_are_unique(self):
        batch = {hs.generate_password(24) for _ in range(1000)}
        self.assertEqual(len(batch), 1000)


class PassphraseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.words = hs.load_wordlist()

    def test_wordlist_is_clean(self):
        self.assertGreaterEqual(len(self.words), 1000)
        self.assertEqual(len(self.words), len(set(self.words)))
        for w in self.words:
            self.assertTrue(w.isalpha() and w.islower(), w)

    def test_default_shape(self):
        parts = hs.generate_passphrase(wordlist=self.words).split("-")
        self.assertEqual(len(parts), hs.DEFAULT_WORDS + 1)  # words + number
        self.assertRegex(parts[-1], r"^\d{2}$")
        for p in parts[:-1]:
            self.assertIn(p.lower(), self.words)
            self.assertTrue(p[0].isupper())

    def test_plain_and_separator(self):
        phrase = hs.generate_passphrase(5, separator=" ", capitalize=False,
                                        number=False, wordlist=self.words)
        parts = phrase.split(" ")
        self.assertEqual(len(parts), 5)
        self.assertTrue(all(p in self.words for p in parts))

    def test_rejects_bad_word_counts(self):
        for n in (hs.MIN_WORDS - 1, hs.MAX_WORDS + 1):
            with self.assertRaises(ValueError):
                hs.generate_passphrase(n, wordlist=self.words)


class StrengthTests(unittest.TestCase):
    def test_password_entropy(self):
        self.assertAlmostEqual(hs.password_entropy(10),
                               10 * math.log2(len(hs.charset())))

    def test_passphrase_entropy(self):
        self.assertAlmostEqual(hs.passphrase_entropy(4, 1024, number=False), 40)
        self.assertAlmostEqual(hs.passphrase_entropy(4, 1024), 40 + math.log2(100))

    def test_defaults_are_strong(self):
        self.assertGreaterEqual(hs.password_entropy(hs.DEFAULT_LENGTH), 100)
        n = len(hs.load_wordlist())
        self.assertGreaterEqual(hs.passphrase_entropy(hs.DEFAULT_WORDS, n), 80)

    def test_labels(self):
        self.assertEqual(hs.strength_label(40), "weak")
        self.assertEqual(hs.strength_label(70), "fair")
        self.assertEqual(hs.strength_label(90), "strong")
        self.assertEqual(hs.strength_label(150), "very strong")


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = hs.main(list(argv))
        return code, out.getvalue().splitlines(), err.getvalue()

    def test_count_and_length(self):
        code, lines, _ = self.run_cli("-l", "32", "-n", "5", "-q")
        self.assertEqual(code, 0)
        self.assertEqual(len(lines), 5)
        self.assertTrue(all(len(line) == 32 for line in lines))

    def test_passphrase_flag(self):
        code, lines, err = self.run_cli("-p", "-w", "6")
        self.assertEqual(code, 0)
        self.assertEqual(len(lines[0].split("-")), 7)
        self.assertIn("bits", err)

    def test_bad_length_exits(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            hs.main(["-l", "5"])


if __name__ == "__main__":
    unittest.main()
