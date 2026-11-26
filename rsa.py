"""
Educational RSA built from scratch.

    * extended_gcd   - extended Euclidean algorithm
    * mod_inverse    - modular inverse built on extended_gcd
    * mod_pow        - binary exponentiation
    * is_probable_prime - Fermat primality test
    * generate_keys  - key generation with large random primes
    * encrypt / decrypt - text <-> integer blocks <-> RSA

"""

import secrets
from dataclasses import dataclass
from math import isqrt

PUBLIC_EXPONENT = 65537


# --------------------------------------------------------------------------
# Number theory
# --------------------------------------------------------------------------
def gcd(a, b):
    while b:
        a, b = b, a % b
    return abs(a)


def extended_gcd(a, b, verbose=False):
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    if verbose:
        print(f"{'quotient':>10} {'remainder':>12} {'x':>10} {'y':>10}")
        print(f"{'-':>10} {old_r:>12} {old_x:>10} {old_y:>10}")
        print(f"{'-':>10} {r:>12} {x:>10} {y:>10}")
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
        if verbose:
            print(f"{q:>10} {r:>12} {x:>10} {y:>10}")
    if verbose:
        print(f"\ngcd = {old_r}  (last non-zero remainder)")
        print(f"{a} * ({old_x}) + {b} * ({old_y}) = {old_r}")
    return old_r, old_x, old_y


def mod_inverse(a, m, verbose=False):
    g, x, _ = extended_gcd(a % m, m, verbose)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m} (gcd = {g})")
    return x % m


def mod_pow(base, exp, mod, verbose=False):
    if mod == 1:
        return 0
    result = 1
    base %= mod
    if verbose:
        print(f"exponent {exp} in binary = {bin(exp)[2:]}  (read from the right)")
        print(f"{'bit':>4} {'result':>10} {'base':>10}")
    while exp > 0:
        bit = exp & 1
        if bit:
            result = (result * base) % mod
        if verbose:
            print(f"{bit:>4} {result:>10} {base:>10}")
        base = (base * base) % mod
        exp >>= 1
    return result


# --------------------------------------------------------------------------
# Primes
# --------------------------------------------------------------------------
def _small_primes(limit=1000):
    sieve = [True] * (limit + 1)
    sieve[0:2] = [False, False]
    for i in range(2, isqrt(limit) + 1):
        if sieve[i]:
            for j in range(i * i, limit + 1, i):
                sieve[j] = False
    return [i for i, is_p in enumerate(sieve) if is_p]


SMALL_PRIMES = _small_primes()


def is_probable_prime(n, k=20):
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    for _ in range(k):
        a = 2 + secrets.randbelow(n - 3)
        if mod_pow(a, n - 1, n) != 1:
            return False
    return True


def generate_prime(bits):
    if bits < 8:
        raise ValueError("bits must be at least 8")
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------
@dataclass
class KeyPair:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public(self):
        return (self.n, self.e)

    @property
    def private(self):
        return (self.n, self.d)


def generate_keys(bits=512):
    if bits < 32:
        raise ValueError("bits must be at least 32")
    p_bits = bits // 2
    q_bits = bits - p_bits
    while True:
        p = generate_prime(p_bits)
        q = generate_prime(q_bits)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if gcd(PUBLIC_EXPONENT, phi) != 1:
            continue
        n = p * q
        d = mod_inverse(PUBLIC_EXPONENT, phi)
        return KeyPair(n=n, e=PUBLIC_EXPONENT, d=d, p=p, q=q)


# --------------------------------------------------------------------------
# Text <-> integers
# --------------------------------------------------------------------------
def _data_bytes_per_block(n):
    return (n.bit_length() - 1) // 8 - 1


def text_to_blocks(text, n):
    size = _data_bytes_per_block(n)
    if size < 1:
        raise ValueError("modulus too small to hold any text")
    data = text.encode("utf-8")
    return [
        int.from_bytes(b"\x01" + data[i:i + size], "big")
        for i in range(0, len(data), size)
    ]


def blocks_to_text(blocks):
    data = b""
    for m in blocks:
        raw = m.to_bytes((m.bit_length() + 7) // 8, "big")
        data += raw[1:]
    return data.decode("utf-8")


# --------------------------------------------------------------------------
# Encrypt / decrypt
# --------------------------------------------------------------------------
def encrypt(text, public_key):
    """Encrypt text with (n, e). Returns a list of integer ciphertext blocks."""
    n, e = public_key
    return [mod_pow(m, e, n) for m in text_to_blocks(text, n)]


def decrypt(blocks, private_key):
    """Decrypt ciphertext blocks with (n, d). Returns the original text."""
    n, d = private_key
    return blocks_to_text([mod_pow(c, d, n) for c in blocks])


def format_ciphertext(blocks):
    """Ciphertext blocks as one copy-pasteable hex string."""
    return ":".join(format(c, "x") for c in blocks)


def parse_ciphertext(s):
    """Inverse of format_ciphertext."""
    return [int(part, 16) for part in s.strip().split(":") if part]


# --------------------------------------------------------------------------
# Why small keys are dangerous (teaching demo)
# --------------------------------------------------------------------------
def factor_small(n):
    """Factor n by trial division. Only feasible for tiny moduli."""
    if n % 2 == 0:
        return 2, n // 2
    f = 3
    limit = isqrt(n)
    while f <= limit:
        if n % f == 0:
            return f, n // f
        f += 2
    raise ValueError("n is prime")


def crack_private_key(public_key):
    """Recover d from a tiny public key by factoring n."""
    n, e = public_key
    p, q = factor_small(n)
    return mod_inverse(e, (p - 1) * (q - 1))
