"""The group G1 of the pairing-friendly curve BLS12-381, and the little of G2 that this game needs.

You do not need to read this file to do the exercise.

It is a slow teaching program for this classroom game only. It does not hide secret numbers
from timing attacks, and it has no pairing: the game checks its pairing equations in another,
equivalent way (see oracle.py). Real programs should use a maintained, reviewed library.

A G1 point is a pair (x, y) of numbers mod P, and None is the point at infinity, the zero of
the group. Points travel as 48 bytes in the compressed ZCash form that the page uses too.
G2 is only used to compute the setup's digest, so it can only multiply and encode.
"""

P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001  # the number of points in G1
HALF = (P - 1) // 2

G1 = (0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
      0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1)

# G2 generator: x = x0 + x1*u, y = y0 + y1*u, with u*u = -1. Fp2 values are pairs (c0, c1).
G2 = ((0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
       0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E),
      (0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
       0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE))


# ---- G1 in Jacobian coordinates (X, Y, Z) for x = X/Z^2, y = Y/Z^3. Z = 0 is infinity. ----

def _double(X, Y, Z):
    if Z == 0 or Y == 0:
        return 1, 1, 0
    a = X * X % P
    b = Y * Y % P
    c = b * b % P
    d = 2 * ((X + b) * (X + b) - a - c) % P
    e = 3 * a % P
    x3 = (e * e - 2 * d) % P
    return x3, (e * (d - x3) - 8 * c) % P, 2 * Y * Z % P


def _add_affine(X, Y, Z, x2, y2):
    """(X, Y, Z) + (x2, y2), where the second point is affine and not infinity."""
    if Z == 0:
        return x2, y2, 1
    zz = Z * Z % P
    h = (x2 * zz - X) % P
    r = (y2 * zz * Z - Y) % P
    if h == 0:
        return _double(X, Y, Z) if r == 0 else (1, 1, 0)
    hh = h * h % P
    hhh = h * hh % P
    v = X * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - Y * hhh) % P, Z * h % P


def _affine(X, Y, Z):
    if Z == 0:
        return None
    zi = pow(Z, -1, P)
    zi2 = zi * zi % P
    return X * zi2 % P, Y * zi2 * zi % P


def add(p, q):
    """p + q."""
    if p is None or q is None:
        return q if p is None else p
    return _affine(*_add_affine(p[0], p[1], 1, q[0], q[1]))


def negate(p):
    """-p."""
    return None if p is None else (p[0], -p[1] % P)


def multiply(number, p):
    """number * p, for any whole number >= 0, by double and add."""
    if p is None or number == 0:
        return None
    X, Y, Z = 1, 1, 0
    for bit in bin(number)[2:]:
        X, Y, Z = _double(X, Y, Z)
        if bit == "1":
            X, Y, Z = _add_affine(X, Y, Z, p[0], p[1])
    return _affine(X, Y, Z)


def on_curve(p):
    return p is None or (p[1] * p[1] - p[0] ** 3 - 4) % P == 0


def in_group(p):
    """On the curve and in the subgroup of R points: R * p is infinity."""
    return on_curve(p) and multiply(R, p) is None


def encode(p):
    """The 48-byte compressed form. The top three bits are flags: compressed, infinity, larger y."""
    if p is None:
        return b"\xc0" + bytes(47)
    data = bytearray(p[0].to_bytes(48, "big"))
    data[0] |= 0xA0 if p[1] > HALF else 0x80
    return bytes(data)


def decode(data):
    """Read 48 bytes strictly: the same encodings that the page's library accepts, and no others."""
    if not isinstance(data, bytes) or len(data) != 48:
        raise ValueError("a G1 point is 48 bytes")
    flags = data[0] >> 5
    if not flags & 0b100:
        raise ValueError("the compression flag is not set")
    body = bytes([data[0] & 0x1F]) + data[1:]
    if flags & 0b010:
        if flags & 0b001 or any(body):
            raise ValueError("not the one encoding of infinity")
        return None
    x = int.from_bytes(body, "big")
    if x >= P:
        raise ValueError("x is not below P")
    y2 = (x * x * x + 4) % P
    y = pow(y2, (P + 1) // 4, P)  # P is 3 mod 4, so this is a square root when one exists
    if y * y % P != y2:
        raise ValueError("no point has this x")
    if (y > HALF) != bool(flags & 0b001):
        y = P - y
    point = (x, y)
    if not in_group(point):
        raise ValueError("the point is not in the group of R points")
    return point


# ---- G2, affine, only for the setup ----

def _f2_mul(a, b):
    return (a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P


def _f2_inv(a):
    norm = pow(a[0] * a[0] + a[1] * a[1], -1, P)
    return a[0] * norm % P, -a[1] * norm % P


def _f2_sub(a, b):
    return (a[0] - b[0]) % P, (a[1] - b[1]) % P


def _g2_add(p, q):
    if p is None or q is None:
        return q if p is None else p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2:
        if y1 != y2:
            return None
        xx = _f2_mul(x1, x1)
        slope = _f2_mul((3 * xx[0] % P, 3 * xx[1] % P), _f2_inv((2 * y1[0] % P, 2 * y1[1] % P)))
    else:
        slope = _f2_mul(_f2_sub(y2, y1), _f2_inv(_f2_sub(x2, x1)))
    x3 = _f2_sub(_f2_sub(_f2_mul(slope, slope), x1), x2)
    return x3, _f2_sub(_f2_mul(slope, _f2_sub(x1, x3)), y1)


def g2_multiply(number, p):
    result = None
    for bit in bin(number)[2:]:
        result = _g2_add(result, result)
        if bit == "1":
            result = _g2_add(result, p)
    return result


def g2_encode(p):
    """The 96-byte compressed form: x1 then x0, flags in the first byte."""
    if p is None:
        return b"\xc0" + bytes(95)
    (x0, x1), (y0, y1) = p
    larger = y1 > HALF if y1 else y0 > HALF
    data = bytearray(x1.to_bytes(48, "big") + x0.to_bytes(48, "big"))
    data[0] |= 0xA0 if larger else 0x80
    return bytes(data)
