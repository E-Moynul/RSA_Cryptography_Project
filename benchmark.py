"""
benchmark.py - naive modular exponentiation vs binary exponentiation

Naive:   multiply `base` by itself `exp` times (taking the remainder each time)
Binary:  square-and-multiply, about log2(exp) steps

Run:  python benchmark.py      (saves benchmark.png if matplotlib is installed)
"""

import time

import rsa


def naive_mod_pow(base, exp, mod):
    result = 1
    for _ in range(exp):
        result = (result * base) % mod
    return result


def timed(fn, *args, repeats=1):
    start = time.perf_counter()
    for _ in range(repeats):
        fn(*args)
    return (time.perf_counter() - start) / repeats


def main():
    mod = 1_000_000_007
    base = 123_456_789
    exponents = [10**3, 10**4, 10**5, 10**6, 10**7]

    naive_times, binary_times = [], []
    print(f"{'exponent':>12} {'naive (s)':>14} {'binary (s)':>14} {'speed-up':>12}")
    for exp in exponents:
        assert naive_mod_pow(base, exp, mod) == rsa.mod_pow(base, exp, mod)
        t_naive = timed(naive_mod_pow, base, exp, mod)
        t_binary = timed(rsa.mod_pow, base, exp, mod, repeats=2000)
        naive_times.append(t_naive)
        binary_times.append(t_binary)
        print(f"{exp:>12} {t_naive:>14.6f} {t_binary:>14.8f} {t_naive / t_binary:>11.0f}x")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n(matplotlib not installed - skipping the chart)")
        return

    plt.figure(figsize=(7, 4.5))
    plt.loglog(exponents, naive_times, "o-", label="naive loop  O(exp)")
    plt.loglog(exponents, binary_times, "s-", label="binary exponentiation  O(log exp)")
    plt.xlabel("exponent")
    plt.ylabel("time per call (seconds)")
    plt.title("Modular exponentiation: naive vs binary")
    plt.grid(True, which="both", alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig("benchmark.png", dpi=150)
    print("\nSaved benchmark.png")


if __name__ == "__main__":
    main()
