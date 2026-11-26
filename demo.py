"""
demo.py - command-line demo for rsa.py

    python demo.py                      full demo (default)
    python demo.py walkthrough          the classic small example, step by step
    python demo.py keygen --bits 512    write public_key.json / private_key.json
    python demo.py encrypt "hello"      encrypt with public_key.json
    python demo.py decrypt <ciphertext> decrypt with private_key.json
    python demo.py attack               break a tiny key by factoring n
"""

import argparse
import json
import sys

import rsa

USE_COLOR = sys.stdout.isatty()


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def title(text):
    line = "=" * 64
    print(f"\n{c(line, '36')}\n{c(text, '1;36')}\n{c(line, '36')}")


def short(x, width=24):
    s = str(x)
    return s if len(s) <= width else f"{s[:width // 2 - 1]}...{s[-(width // 2 - 2):]} ({len(s)} digits)"


# --------------------------------------------------------------------------
def cmd_walkthrough(_args):
    title("RSA walkthrough with tiny numbers")
    p, q, e, m = 61, 53, 17, 65
    n, phi = p * q, (p - 1) * (q - 1)
    print(f"Pick two primes:        p = {p}, q = {q}")
    print(f"Modulus:                n = p*q = {n}")
    print(f"Totient:                phi = (p-1)(q-1) = {phi}")
    print(f"Public exponent:        e = {e}   (gcd(e, phi) = {rsa.gcd(e, phi)})")

    title(f"Step 1: private key d = inverse of {e} mod {phi}  (extended Euclid)")
    d = rsa.mod_inverse(e, phi, verbose=True)
    print(c(f"\nd = {d}", "1;32") + f"   check: {e}*{d} mod {phi} = {(e * d) % phi}")

    title(f"Step 2: encrypt m = {m}:  c = m^e mod n  (binary exponentiation)")
    cipher = rsa.mod_pow(m, e, n, verbose=True)
    print(c(f"\nciphertext c = {cipher}", "1;32"))

    title(f"Step 3: decrypt:  m = c^d mod n  (binary exponentiation)")
    plain = rsa.mod_pow(cipher, d, n, verbose=True)
    print(c(f"\ndecrypted m = {plain}", "1;32") + ("   OK" if plain == m else "   MISMATCH"))


def cmd_keygen(args):
    title(f"Generating {args.bits}-bit RSA keys")
    keys = rsa.generate_keys(args.bits)
    with open("public_key.json", "w") as f:
        json.dump({"n": keys.n, "e": keys.e}, f, indent=2)
    with open("private_key.json", "w") as f:
        json.dump({"n": keys.n, "d": keys.d}, f, indent=2)
    print(f"n (modulus)  : {short(keys.n)}")
    print(f"e (public)   : {keys.e}")
    print(f"d (private)  : {short(keys.d)}")
    print(c("\nSaved public_key.json and private_key.json", "32"))
    print(c("Keep private_key.json secret (and never reuse these toy keys for real data).", "33"))


def _load(path, second):
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        sys.exit(f"{path} not found. Run:  python demo.py keygen")
    return data["n"], data[second]


def cmd_encrypt(args):
    key = _load(args.key, "e")
    cipher = rsa.encrypt(args.message, key)
    print(rsa.format_ciphertext(cipher))


def cmd_decrypt(args):
    key = _load(args.key, "d")
    print(rsa.decrypt(rsa.parse_ciphertext(args.ciphertext), key))


def cmd_attack(args):
    title(f"Breaking a tiny {args.bits}-bit key")
    keys = rsa.generate_keys(args.bits)
    msg = "hi"
    cipher = rsa.encrypt(msg, keys.public)
    print(f"Public key (n, e) = ({keys.n}, {keys.e})")
    print(f"Ciphertext        = {rsa.format_ciphertext(cipher)}")
    print("\nAttacker factors n by trial division...")
    p, q = rsa.factor_small(keys.n)
    print(f"  n = {p} x {q}")
    d = rsa.crack_private_key(keys.public)
    print(f"  recovered private exponent d = {d}")
    print(c(f"\nDecrypted by attacker: {rsa.decrypt(cipher, (keys.n, d))!r}", "1;31"))
    print("\nThis works only because n is tiny. Factoring a 2048-bit n is infeasible,")
    print("which is exactly why real RSA keys are that long.")


def cmd_demo(_args):
    title("RSA from scratch - full demo (512-bit keys)")
    keys = rsa.generate_keys(512)
    print(f"p = {short(keys.p)}")
    print(f"q = {short(keys.q)}")
    print(f"n = {short(keys.n)}")
    print(f"e = {keys.e}")
    print(f"d = {short(keys.d)}")

    message = "Hello from RSA built from scratch!"
    print(f"\nMessage   : {message}")
    cipher = rsa.encrypt(message, keys.public)
    print(f"Ciphertext: {short(rsa.format_ciphertext(cipher), 60)}")
    plain = rsa.decrypt(cipher, keys.private)
    print(f"Decrypted : {c(plain, '1;32')}")
    print("Round trip:", c("OK", "1;32") if plain == message else c("FAILED", "1;31"))
    print("\nTry also:  walkthrough | keygen | encrypt | decrypt | attack")


def main():
    parser = argparse.ArgumentParser(description="RSA from scratch - demo")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("walkthrough", help="classic small example, step by step").set_defaults(func=cmd_walkthrough)

    kg = sub.add_parser("keygen", help="generate keys and save them as JSON")
    kg.add_argument("--bits", type=int, default=512)
    kg.set_defaults(func=cmd_keygen)

    en = sub.add_parser("encrypt", help="encrypt a message with the public key")
    en.add_argument("message")
    en.add_argument("--key", default="public_key.json")
    en.set_defaults(func=cmd_encrypt)

    de = sub.add_parser("decrypt", help="decrypt a ciphertext with the private key")
    de.add_argument("ciphertext")
    de.add_argument("--key", default="private_key.json")
    de.set_defaults(func=cmd_decrypt)

    at = sub.add_parser("attack", help="break a tiny key by factoring n")
    at.add_argument("--bits", type=int, default=32)
    at.set_defaults(func=cmd_attack)

    args = parser.parse_args()
    (args.func if args.command else cmd_demo)(args)


if __name__ == "__main__":
    main()
