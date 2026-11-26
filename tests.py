"""Tests for rsa.py. Run with:  python tests.py"""

import random
import unittest

import rsa


class TestEuclid(unittest.TestCase):
    def test_gcd_known(self):
        self.assertEqual(rsa.gcd(48, 18), 6)
        self.assertEqual(rsa.gcd(17, 3120), 1)

    def test_bezout_identity(self):
        for _ in range(500):
            a, b = random.randint(1, 10**9), random.randint(1, 10**9)
            g, x, y = rsa.extended_gcd(a, b)
            self.assertEqual(a * x + b * y, g)
            self.assertEqual(g, rsa.gcd(a, b))

    def test_mod_inverse(self):
        self.assertEqual(rsa.mod_inverse(17, 3120), 2753)  # textbook example
        for _ in range(500):
            m = random.randint(3, 10**9)
            a = random.randint(1, m - 1)
            if rsa.gcd(a, m) == 1:
                self.assertEqual((a * rsa.mod_inverse(a, m)) % m, 1)

    def test_mod_inverse_missing(self):
        with self.assertRaises(ValueError):
            rsa.mod_inverse(6, 9)


class TestModPow(unittest.TestCase):
    def test_matches_builtin(self):
        # the built-in pow is used ONLY here, as a reference to check against
        for _ in range(1000):
            base = random.randint(0, 10**30)
            exp = random.randint(0, 10**30)
            mod = random.randint(1, 10**30)
            self.assertEqual(rsa.mod_pow(base, exp, mod), pow(base, exp, mod))

    def test_edge_cases(self):
        self.assertEqual(rsa.mod_pow(5, 0, 7), 1)
        self.assertEqual(rsa.mod_pow(5, 3, 1), 0)
        self.assertEqual(rsa.mod_pow(0, 5, 7), 0)


class TestPrimes(unittest.TestCase):
    def test_known_primes(self):
        for p in (2, 3, 5, 97, 7919, 104729, 2**61 - 1):
            self.assertTrue(rsa.is_probable_prime(p), p)

    def test_known_composites(self):
        for c in (0, 1, 4, 100, 7917, 104729 * 7919, (2**31 - 1) * (2**19 - 1)):
            self.assertFalse(rsa.is_probable_prime(c), c)

    def test_generate_prime_bit_length(self):
        for bits in (16, 64, 128):
            p = rsa.generate_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(rsa.is_probable_prime(p))


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = rsa.generate_keys(512)

    def test_key_properties(self):
        k = self.keys
        self.assertEqual(k.n, k.p * k.q)
        self.assertEqual(k.n.bit_length(), 512)
        self.assertEqual((k.e * k.d) % ((k.p - 1) * (k.q - 1)), 1)

    def test_round_trip(self):
        messages = [
            "Hello, RSA!",
            "",
            "a",
            "The quick brown fox jumps over the lazy dog. " * 20,
            "Unicode works too: বাংলা, 日本語, ñ, 🤖",
        ]
        for msg in messages:
            cipher = rsa.encrypt(msg, self.keys.public)
            self.assertEqual(rsa.decrypt(cipher, self.keys.private), msg)

    def test_ciphertext_differs_from_plaintext(self):
        blocks = rsa.text_to_blocks("secret", self.keys.n)
        self.assertNotEqual(rsa.encrypt("secret", self.keys.public), blocks)

    def test_ciphertext_string_round_trip(self):
        cipher = rsa.encrypt("hi there", self.keys.public)
        s = rsa.format_ciphertext(cipher)
        self.assertEqual(rsa.parse_ciphertext(s), cipher)

    def test_blocks_are_smaller_than_n(self):
        text = "x" * 1000
        for block in rsa.text_to_blocks(text, self.keys.n):
            self.assertLess(block, self.keys.n)

    def test_small_key_can_be_cracked(self):
        small = rsa.generate_keys(32)
        d = rsa.crack_private_key(small.public)
        cipher = rsa.encrypt("hi", small.public)
        self.assertEqual(rsa.decrypt(cipher, (small.n, d)), "hi")


if __name__ == "__main__":
    unittest.main(verbosity=2)
