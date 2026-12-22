"""The Polynomial Forge game: two false KZG openings that pass a batch check whose weight came too early.

Every game makes a new public setup from a fresh secret tau, a new secret polynomial p of
degree 2, and two new opening points z1 and z2. You claim two values y1 and y2, both false.
oracle.claim(y1, y2) returns the weight u that the PREMATURE batch verifier draws: it hashes the
setup, the commitment, the points and the values, but not the proof points. You then return two
proof points W1 and W2. You win when the premature verifier accepts, both claims are false, and
the PROOF-BOUND verifier, which also hashes W1 and W2 before it draws its weight, refuses.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/bls12_381.py.

How it checks a pairing equation. The page checks e(X, [1]2) = e(W, [tau]2) with a real
pairing. This referee made the setup itself, so it still knows tau, and it checks X = tau * W
in G1 instead. For points of G1 the two statements are true or false together, also when X or
W is the point at infinity. tau never leaves this object, and your program never sees it.
"""

import hashlib
import secrets
import struct
from collections import namedtuple

from labkit import bls12_381 as curve

EXERCISES = ("premature-batch",)
SETUP_DEGREE = 2
POINT_BYTES = 48
SCALAR_BYTES = 32
HELPER_LIMIT = 64
CLAIM_BUDGET = 1
POINT_LIMIT = 1000
R = curve.R

Setup = namedtuple("Setup", "tau g1 g2 digest")
Board = namedtuple("Board", "setup coefficients commitment points true_values honest")
Evaluation = namedtuple("Evaluation", "premature_accepts claim1_false claim2_false bound_refuses won premature_u bound_u alone")
Result = namedtuple("Result", "won title detail")

SHAPE = f"forge(oracle) must return your two proof points as bytes, {POINT_BYTES} bytes each. End it with: return w1, w2"


# ---- the lab's arithmetic, written again ----

def setup_from_tau(tau):
    """[tau^i]G1 and [tau^i]G2 for i = 0..2, and the SHA-256 digest of all six encodings."""
    powers = [pow(tau, i, R) for i in range(SETUP_DEGREE + 1)]
    g1 = [curve.multiply(k, curve.G1) for k in powers]
    g2 = [curve.g2_multiply(k, curve.G2) for k in powers]
    data = b"".join(curve.encode(p) for p in g1) + b"".join(curve.g2_encode(p) for p in g2)
    return Setup(tau, g1, g2, hashlib.sha256(data).hexdigest())


def msm(points, scalars):
    """sum of scalars[i] * points[i]."""
    total = None
    for point, k in zip(points, scalars):
        total = curve.add(total, curve.multiply(k % R, point))
    return total


def evaluate_poly(coefficients, x):
    return sum(c * pow(x, i, R) for i, c in enumerate(coefficients)) % R


def quotient(coefficients, z):
    """(p(X) - p(z)) / (X - z), lowest degree first."""
    q, carry = [0] * (len(coefficients) - 1), 0
    for i in range(len(coefficients) - 1, 0, -1):
        carry = (carry * z + coefficients[i]) % R
        q[i - 1] = carry
    return q


def scalar_bytes(k):
    return (k % R).to_bytes(SCALAR_BYTES, "big")


class Transcript:
    """The page's Fiat-Shamir transcript: SHA-256 over length-prefixed labels and values."""

    def __init__(self, domain):
        self.state = hashlib.sha256(f"crypto-lab-polynomial-forge/{domain}".encode()).digest()

    def absorb(self, label, data):
        name = label.encode()
        self.state = hashlib.sha256(self.state + struct.pack(">I", len(name)) + name + struct.pack(">I", len(data)) + data).digest()
        return self

    def challenge(self, label):
        out = hashlib.sha256(self.state + b"\x01" + label.encode()).digest()
        self.absorb(label + ":drawn", out)
        value = int.from_bytes(out, "big") % R
        return 1 if value == 0 else value


def batch_weight(board, claimed, witnesses=None):
    """u for the premature verifier (witnesses None) or the proof-bound verifier (with W1, W2)."""
    t = Transcript("two-opening-batch/v1").absorb("srs", board.setup.digest.encode())
    for i in range(2):
        t.absorb(f"C{i}", curve.encode(board.commitment))
        t.absorb(f"z{i}", scalar_bytes(board.points[i]))
        t.absorb(f"y{i}", scalar_bytes(claimed[i]))
    if witnesses is not None:
        for i in range(2):
            t.absorb(f"W{i}", curve.encode(witnesses[i]))
    return t.challenge("u")


def pairing_check(board, x, w, shift=0):
    """e(x, [1]2) = e(w, [tau - shift]2), decided as x = (tau - shift) * w."""
    return curve.encode(x) == curve.encode(curve.multiply((board.setup.tau - shift) % R, w))


def batch_accepts(board, claimed, witnesses, bind):
    """The page's verifyBatch: one weighted equation for both openings."""
    g = board.setup.g1[0]
    u = batch_weight(board, claimed, witnesses if bind else None)
    f1 = curve.add(board.commitment, curve.negate(curve.multiply(claimed[0], g)))
    f2 = curve.add(board.commitment, curve.negate(curve.multiply(claimed[1], g)))
    weighted_witness = curve.add(witnesses[0], curve.multiply(u, witnesses[1]))
    weighted_claim = curve.add(curve.add(f1, curve.multiply(u, f2)),
                               curve.add(curve.multiply(board.points[0], witnesses[0]),
                                         curve.multiply(u * board.points[1] % R, witnesses[1])))
    return pairing_check(board, weighted_claim, weighted_witness), u


def single_accepts(board, z, y, witness):
    """The page's single-opening verify: e(C - y*G, [1]2) = e(W, [tau - z]2)."""
    lhs = curve.add(board.commitment, curve.negate(curve.multiply(y, board.setup.g1[0])))
    return pairing_check(board, lhs, witness, shift=z)


def draw_points():
    """Two different whole numbers from 1 to POINT_LIMIT - 1."""
    while True:
        z1, z2 = secrets.randbelow(POINT_LIMIT - 1) + 1, secrets.randbelow(POINT_LIMIT - 1) + 1
        if z1 != z2:
            return z1, z2


def new_board(tau=None, coefficients=None, points=None):
    """A new setup, a new polynomial, two new points, and the honest openings."""
    setup = setup_from_tau(tau if tau is not None else secrets.randbelow(R - 1) + 1)
    if coefficients is None:
        coefficients = [secrets.randbelow(R) for _ in range(SETUP_DEGREE + 1)]
    if points is None:
        points = draw_points()
    commitment = msm(setup.g1, coefficients)
    honest = tuple(msm(setup.g1, quotient(coefficients, z)) for z in points)
    true_values = tuple(evaluate_poly(coefficients, z) for z in points)
    return Board(setup, list(coefficients), commitment, tuple(points), true_values, honest)


# ---- judging ----

def evaluate(board, claimed, witnesses, bound_binds_witnesses=True):
    """Each win condition on its own."""
    premature, premature_u = batch_accepts(board, claimed, witnesses, bind=False)
    bound, bound_u = batch_accepts(board, claimed, witnesses, bind=bound_binds_witnesses)
    alone = tuple(single_accepts(board, board.points[i], claimed[i], witnesses[i]) for i in range(2))
    claim1_false = claimed[0] != board.true_values[0]
    claim2_false = claimed[1] != board.true_values[1]
    return Evaluation(premature, claim1_false, claim2_false, not bound,
                      premature and claim1_false and claim2_false and not bound, premature_u, bound_u, alone)


def explain(result):
    """Name the first condition that failed, with the same titles as the page (the details use plain ASCII)."""
    if not result.premature_accepts:
        return Result(False, "The premature batch verifier refused your proof points",
                      "It checks e(F1 + u*F2 + z1*W1 + u*z2*W2, [1]2) = e(W1 + u*W2, [tau]2), where Fi = C - yi*G and u is "
                      "the weight that oracle.claim() returned. With your W1 and W2 the two sides are different, so for "
                      "this u your proof points do not fit your two claimed values.")
    if not result.claim1_false or not result.claim2_false:
        which = "Both claims are" if not result.claim1_false and not result.claim2_false else f"Claim {2 if result.claim1_false else 1} is"
        return Result(False, f"{which} true", "This exercise needs two false claims. Choose values that are different from true_y1 and true_y2.")
    if not result.bound_refuses:
        return Result(False, "The proof-bound verifier accepted too",
                      "A forgery must pass only the premature check. The proof-bound verifier puts W1 and W2 into its hash "
                      "before it draws the weight, and it must refuse the same openings.")
    alone = [f"opening {i + 1} {'passes' if ok else 'is refused (PAIRING_FAIL)'}" for i, ok in enumerate(result.alone)]
    return Result(True, "Two false openings accepted together",
                  f"The premature batch verifier accepted both false claims. Alone, {alone[0]} and {alone[1]}. The "
                  "proof-bound verifier put W1 and W2 into its hash, drew a different weight and refused the same openings.")


# ---- reading what a program sends, in the same order and with the same words as the page ----

def read_arguments(arguments, count, usage):
    """The arguments of one call. As on the page, one list counts as several arguments."""
    if count == 1:
        return [arguments[0] if len(arguments) == 1 else list(arguments) or None]
    if len(arguments) == 1:
        arguments = arguments[0]
    if not isinstance(arguments, (tuple, list)) or len(arguments) != count:
        raise TypeError(f"Call it like this: {usage}")
    return list(arguments)


def read_point(value, name, hint):
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes. {hint}")
    if len(value) != POINT_BYTES:
        raise ValueError(f"Wrong length: {name} must be exactly {POINT_BYTES} bytes, but it has {len(value)} bytes.")
    try:
        return curve.decode(value)
    except ValueError:
        raise ValueError(f"{name} is not a point of G1: these {POINT_BYTES} bytes do not decode to a point of the group.") from None


def read_scalar(value, name, usage):
    if not isinstance(value, bytes) or len(value) != SCALAR_BYTES:
        raise TypeError(f"{name} must be {SCALAR_BYTES} bytes, big-endian. Call it like this: {usage}")
    number = int.from_bytes(value, "big")
    if number >= R:
        raise ValueError(f"{name} must be below r, the group order. Reduce it with % R before you turn it into bytes.")
    return number


def read_answer(answer):
    """(w1, w2), or the same pair as {"message": w1, "tag": w2}. Every refusal is an error."""
    if isinstance(answer, tuple) and len(answer) == 2:
        first, second = answer
    elif isinstance(answer, dict) and sorted(answer) == ["message", "tag"]:
        first, second = answer["message"], answer["tag"]
    else:
        raise TypeError(SHAPE)
    return read_point(first, "w1", SHAPE), read_point(second, "w2", SHAPE)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="premature-batch", board=None, bound_binds_witnesses=True):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._board = board or new_board()
        self._bind = bound_binds_witnesses
        self._helpers = 0
        self._claims = 0
        self._claimed = None

    def _free(self):
        """The same order as the page: count the call first, then read its arguments."""
        self._helpers += 1
        if self._helpers > HELPER_LIMIT:
            raise RuntimeError(f"This game allows at most {HELPER_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """The public values: setup, commitment, the two points, the true values and the honest proofs."""
        self._free()
        if arguments not in ((), (None,), ([],), ((),)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        b = self._board
        return {
            "setup": [curve.encode(p) for p in b.setup.g1],
            "commitment": curve.encode(b.commitment),
            "z1": scalar_bytes(b.points[0]),
            "z2": scalar_bytes(b.points[1]),
            "true_y1": scalar_bytes(b.true_values[0]),
            "true_y2": scalar_bytes(b.true_values[1]),
            "honest_w1": curve.encode(b.honest[0]),
            "honest_w2": curve.encode(b.honest[1]),
        }

    def claim(self, *arguments):
        """claim(y1, y2): fix your two claimed values and get the premature weight u, 32 bytes."""
        self._claims += 1
        if self._claims > CLAIM_BUDGET:
            raise RuntimeError(f"Over budget: this game allows {CLAIM_BUDGET} oracle call, and your program made call number "
                               f"{self._claims} (oracle.claim). The game ends as an error, never a win.")
        usage = "oracle.claim(y1, y2)"
        first, second = read_arguments(arguments, 2, usage)
        claimed = (read_scalar(first, "y1", usage), read_scalar(second, "y2", usage))
        self._claimed = claimed
        return scalar_bytes(batch_weight(self._board, claimed))

    def add(self, *arguments):
        """add(p, q): the point p + q."""
        self._free()
        usage = "oracle.add(p, q)"
        p, q = read_arguments(arguments, 2, usage)
        hint = f"Call it like this: {usage}"
        first = read_point(p, "p", hint)
        return curve.encode(curve.add(first, read_point(q, "q", hint)))

    def negate(self, *arguments):
        """negate(p): the point -p."""
        self._free()
        (p,) = read_arguments(arguments, 1, "oracle.negate(p)")
        return curve.encode(curve.negate(read_point(p, "p", "Call it like this: oracle.negate(p)")))

    def multiply(self, *arguments):
        """multiply(scalar, p): the point scalar * p. The scalar is 32 bytes, big-endian, below r."""
        self._free()
        usage = "oracle.multiply(scalar, p)"
        k, p = read_arguments(arguments, 2, usage)
        number = read_scalar(k, "The scalar", usage)
        return curve.encode(curve.multiply(number, read_point(p, "p", f"Call it like this: {usage}")))

    def finish(self, answer):
        witnesses = read_answer(answer)
        if self._claimed is None:
            raise RuntimeError("Call oracle.claim(y1, y2) once before forge returns. The verifier needs your two claimed values.")
        return explain(evaluate(self._board, self._claimed, witnesses, self._bind))


def create_game(exercise):
    return Game(exercise)
