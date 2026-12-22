"""Two false openings whose errors cancel in the weighted batch check."""

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


def num(data: bytes) -> int:
    return int.from_bytes(data, "big")


def scalar(k: int) -> bytes:
    return (k % R).to_bytes(32, "big")


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    G, tau_G = info["setup"][0], info["setup"][1]
    C = info["commitment"]
    z1, z2 = num(info["z1"]), num(info["z2"])

    # Two false claims.
    y1 = (num(info["true_y1"]) + 1) % R
    y2 = (num(info["true_y2"]) + 2) % R

    # The premature verifier hashes only the setup, C, the points and the values.
    # So the weight u is fixed now, before we choose any proof point.
    u = num(oracle.claim(scalar(y1), scalar(y2)))

    # The check is  F1 + u*F2 + z1*W1 + u*z2*W2 == tau * (W1 + u*W2),  with Fi = C - yi*G.
    # We cannot multiply by tau. But tau * G is public: it is tau_G.
    # So choose W1 + u*W2 = G. Then the right side is tau_G, and W2 = (G - W1) / u.
    # The left side becomes  F1 + u*F2 + z2*G + (z1 - z2)*W1.  Set it equal to tau_G:
    #   W1 = (tau_G - F1 - u*F2 - z2*G) / (z1 - z2)
    # F1 + u*F2 + z2*G = (1 + u)*C - (y1 + u*y2 - z2)*G
    known = oracle.add(oracle.multiply(scalar(1 + u), C), oracle.multiply(scalar(-(y1 + u * y2 - z2)), G))
    w1 = oracle.multiply(scalar(pow(z1 - z2, -1, R)), oracle.add(tau_G, oracle.negate(known)))
    w2 = oracle.multiply(scalar(pow(u, -1, R)), oracle.add(G, oracle.negate(w1)))

    # Each opening alone is still false. Only this one weighted sum works out.
    return w1, w2
