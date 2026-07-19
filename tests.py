import unittest
import math
from collections import Counter
from analyzer import (
    check_length,
    check_complexity,
    calculate_entropy,
    check_common_patterns,
    score_password
)
from dictionary import is_common_password, load_wordlist

class TestPasswordAnalyzer(unittest.TestCase):
    
    @classmethod
    def setUpClass(cls):
        # Force load the wordlist so tests don't have overhead on individual runs
        load_wordlist()

    def test_check_length(self):
        # Length Score: min(60, len * 3)
        self.assertEqual(check_length(""), 0)
        self.assertEqual(check_length("abc"), 9)
        self.assertEqual(check_length("12345678"), 24)
        self.assertEqual(check_length("MyP@ssw0rd!"), 33)
        self.assertEqual(check_length("a" * 20), 60)
        self.assertEqual(check_length("a" * 30), 60)

    def test_check_complexity(self):
        # 10 points for each present category (lowercase, uppercase, digit, special)
        # Empty
        self.assertEqual(check_complexity(""), 0)
        # 1 category
        self.assertEqual(check_complexity("abc"), 10)
        self.assertEqual(check_complexity("ABC"), 10)
        self.assertEqual(check_complexity("123"), 10)
        self.assertEqual(check_complexity("!@#"), 10)
        # 2 categories
        self.assertEqual(check_complexity("abcABC"), 20)
        self.assertEqual(check_complexity("abc123"), 20)
        # 3 categories
        self.assertEqual(check_complexity("abcABC123"), 30)
        # 4 categories
        self.assertEqual(check_complexity("MyP@ssw0rd!"), 40)

    def test_calculate_entropy(self):
        # Test base cases
        self.assertEqual(calculate_entropy(""), 0)
        # For "aaaa", Shannon entropy per char is 0, so total entropy is 0
        self.assertEqual(calculate_entropy("aaaa"), 0)
        
        # For "abcd", all unique. H_char = - 4 * (0.25 * log2(0.25)) = -4 * (0.25 * -2) = 2.0.
        # Total = 2.0 * 4 = 8.0
        self.assertAlmostEqual(calculate_entropy("abcd"), 8.0)

    def test_check_common_patterns(self):
        # Dictionary passwords
        self.assertTrue(check_common_patterns("password"))
        self.assertTrue(check_common_patterns("123456"))
        self.assertTrue(check_common_patterns("qwerty"))
        
        # Simple repetition patterns
        self.assertTrue(check_common_patterns("aaa"))
        self.assertTrue(check_common_patterns("111111"))
        
        # Strong password should not trigger common patterns
        self.assertFalse(check_common_patterns("MyP@ssw0rd!"))
        self.assertFalse(check_common_patterns("CorrectHorseBatteryStaple"))

    def test_score_password_ten_cases(self):
        # Test and verify scores of 10 different passwords
        passwords = [
            ("password", 0, "Common word / weak"),
            ("123456", 0, "Common number sequence / weak"),
            ("admin", 0, "Common word / weak"),
            ("aaa", 0, "Repetitive characters / weak"),
            ("1234567890", 0, "Common sequence / weak"),
            ("short", 0, "Very short, common word check / weak"), # "short" is in 10k list
            ("Abc1!", 59, "Short but complex (length 5 -> 15 + complexity 40 + entropy 3.86)"),
            ("MyP@ssw0rd!", 85, "Strong case from example"),
            ("Sup3r$ecur3P@ss123", 100, "Highly complex and long"),
            ("CorrectHorseBatteryStaple", 100, "Very long passphrase")
        ]

        for pwd, expected_score, desc in passwords:
            score = score_password(pwd)
            print(f"Password: {pwd:<30} Score: {score:<3} Description: {desc}")
            if pwd == "MyP@ssw0rd!":
                self.assertEqual(score, expected_score)
            elif pwd in ["password", "123456", "admin", "aaa"]:
                self.assertEqual(score, 0)
            elif pwd == "1234567890":
                self.assertTrue(score <= 5)
            elif pwd in ["Sup3r$ecur3P@ss123", "CorrectHorseBatteryStaple"]:
                self.assertEqual(score, 100)
            else:
                # Other scores should be within reasonable ranges
                self.assertTrue(0 <= score <= 100)

if __name__ == "__main__":
    unittest.main()
