# RSA From Scratch

A small, readable implementation of the **RSA cryptosystem in pure Python**, built from the underlying number theory instead of calling a crypto library.

- No external dependencies (the standard library only; `matplotlib` is optional for the benchmark chart)
- The built-in `pow(a, b, m)` is **not** used. It only appears in the tests as a reference to check against.
- Includes a step-by-step walkthrough mode so you can *see* the algorithms work

> **Educational use only.** This is textbook RSA without padding (no OAEP). It is not secure for real-world data.

## What is implemented

| Piece | Where | Used for |
|---|---|---|
| Extended Euclidean algorithm | `extended_gcd` | gcd and Bezout coefficients |
| Modular inverse | `mod_inverse` | private exponent `d` from `e` and `phi` |
| Binary exponentiation (square-and-multiply) | `mod_pow` | fast `m^e mod n` and `c^d mod n` with huge numbers |
| Fermat primality test | `is_probable_prime` | finding large random primes |
| Key generation | `generate_keys` | `p`, `q`, `n`, `e = 65537`, `d` |
| Text to integer blocks | `text_to_blocks` | encrypting messages longer than one block, including Unicode |
| Encrypt / decrypt | `encrypt`, `decrypt` | the RSA operation itself |

## How it works (short version)

1. Pick two large random primes `p` and `q`, and let `n = p * q` and `phi = (p-1)(q-1)`.
2. Choose a public exponent `e` (here `65537`) with `gcd(e, phi) = 1`.
3. Compute the private exponent `d`, the inverse of `e` modulo `phi`, using the **extended Euclidean algorithm**.
4. Encrypt: `c = m^e mod n`. Decrypt: `m = c^d mod n`. Both use **binary exponentiation**, which needs only about `log2(exponent)` multiplications instead of `exponent` of them.

## Quick start

```bash
git clone https://github.com/E-Moynul/rsa-from-scratch.git
cd rsa-from-scratch

python demo.py                 # full demo with 512-bit keys
python demo.py walkthrough     # the classic p=61, q=53 example, step by step
python demo.py attack          # break a tiny 32-bit key by factoring n

python demo.py keygen --bits 512
python demo.py encrypt "hello world"
python demo.py decrypt <ciphertext printed above>

python tests.py                # run the unit tests
python benchmark.py            # naive vs binary exponentiation
```

Requires Python 3.8+.

## Example output

`python demo.py`

```
RSA from scratch - full demo (512-bit keys)
p = 10867052808...0960270259 (78 digits)
q = 92279004261...3670505759 (77 digits)
n = 10028008124...5855921581 (155 digits)
e = 65537
d = 82688185151...3919112353 (154 digits)

Message   : Hello from RSA built from scratch!
Ciphertext: 5759cbbc83b8775842c325704a96f...897f1096d944f42cf8974725f7fb (128 digits)
Decrypted : Hello from RSA built from scratch!
Round trip: OK
```

`python demo.py walkthrough` (extended Euclid, finding `d` for `e = 17`, `phi = 3120`)

```
  quotient    remainder          x          y
         -           17          1          0
         -         3120          0          1
         0           17          1          0
       183            9       -183          1
         1            8        184         -1
         1            1       -367          2
         8            0       3120        -17

gcd = 1  (last non-zero remainder)
Bezout: 17 * (-367) + 3120 * (2) = 1        ->   d = -367 mod 3120 = 2753
```

## Why binary exponentiation matters

![benchmark](benchmark.png)

| exponent | naive loop | binary exponentiation | speed-up |
|---:|---:|---:|---:|
| 1,000 | 0.000036 s | 0.00000082 s | 44x |
| 100,000 | 0.003357 s | 0.00000128 s | 2,632x |
| 10,000,000 | 0.550013 s | 0.00000228 s | 241,420x |

RSA exponents have hundreds of digits, so the naive approach is not just slow, it is impossible.

## Why small keys are dangerous

`python demo.py attack` generates a 32-bit key, factors `n` with trial division in a fraction of a second, rebuilds the private key and decrypts the message. This is why real RSA uses moduli of 2048 bits or more.

## Limitations

- **No padding.** Textbook RSA is deterministic and malleable. Real systems use OAEP.
- **Fermat test, not Miller-Rabin.** Carmichael numbers (for example 561) pass the Fermat test for every base coprime to them, so the test can be fooled. Miller-Rabin avoids this.
- Not constant-time, so it is vulnerable to timing attacks.
- Not audited. Use a vetted library such as `cryptography` for anything real.

## Project structure

```
rsa.py         core algorithms
demo.py        command-line demo (walkthrough, keygen, encrypt, decrypt, attack)
tests.py       unit tests (cross-checked against Python's built-in pow)
benchmark.py   naive vs binary exponentiation
```

## Possible extensions

- Miller-Rabin primality test
- OAEP padding
- Chinese Remainder Theorem speed-up for decryption
- A C++ version using `__int128` or GMP
