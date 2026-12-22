"""Make the premature batch verifier accept two false claims.

The game commits to a secret polynomial p of degree 2 and names two points z1 and z2.
You claim two values for p(z1) and p(z2) that are both false. oracle.claim(y1, y2)
returns the weight u that the premature batch verifier will use. Then you return two
proof points w1 and w2 (48 bytes each). The premature verifier must accept them, and
the proof-bound verifier must refuse them.
"""

# The number of points in G1. Every number below is a number mod R.
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def num(data: bytes) -> int:
    """A 32-byte value from the game, as a Python int."""
    return int.from_bytes(data, "big")


def scalar(k: int) -> bytes:
    """A Python int as the 32 bytes that the oracle expects (reduced mod R)."""
    return (k % R).to_bytes(32, "big")


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    G, tau_G = info["setup"][0], info["setup"][1]  # the points [1]G and [tau]G, 48 bytes each
    C = info["commitment"]  # C = [p(tau)]G, 48 bytes
    z1, z2 = num(info["z1"]), num(info["z2"])
    print("z1 =", z1, " z2 =", z2)

    # Two false claims: the true values plus 1 and plus 2.
    y1 = (num(info["true_y1"]) + 1) % R
    y2 = (num(info["true_y2"]) + 2) % R
    u = num(oracle.claim(scalar(y1), scalar(y2)))
    print("u =", u)

    # TODO: build two proof points w1 and w2 that pass the premature check with this u.
    # The check: F1 + u*F2 + z1*W1 + u*z2*W2 == tau * (W1 + u*W2), with Fi = C - yi*G.
    # You can use oracle.add(p, q), oracle.negate(p) and oracle.multiply(scalar(k), p).
    # For now this returns the honest proofs. They fit the true values, not your claims.
    return info["honest_w1"], info["honest_w2"]
