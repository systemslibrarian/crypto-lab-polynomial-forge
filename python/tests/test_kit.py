"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import bls12_381 as curve  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "premature-batch.json").read_text(encoding="utf-8"))
KNOWN, PUBLISHED = FIXTURE["known_tau"], FIXTURE["published_setup"]
SOLUTION = ROOT / "solutions" / "premature_batch.py"
STARTER = ROOT / "starters" / "premature_batch.py"
# The control is the solution without its key idea: it ignores the weight that claim() returned.
WEIGHT_LINE = "u = num(oracle.claim(scalar(y1), scalar(y2)))"


def h(text):
    return bytes.fromhex(text)


def known_board():
    return oracle.new_board(int(KNOWN["tau"]), [int(c) for c in KNOWN["coefficients"]], tuple(int(z) for z in KNOWN["z"]))


BOARD = known_board()
FALSE = tuple(int(y) for y in KNOWN["claimed_y"])
FORGED = tuple(curve.decode(h(w)) for w in KNOWN["forged_w"])
HONEST = BOARD.honest


def solve(board, claimed, weight=None):
    """The solution's algebra, written with the kit's own curve code."""
    g, tau_g = board.setup.g1[0], board.setup.g1[1]
    (z1, z2), (y1, y2) = board.points, claimed
    u = oracle.batch_weight(board, claimed) if weight is None else weight
    known = curve.add(curve.multiply((1 + u) % oracle.R, board.commitment), curve.multiply(-(y1 + u * y2 - z2) % oracle.R, g))
    w1 = curve.multiply(pow(z1 - z2, -1, oracle.R), curve.add(tau_g, curve.negate(known)))
    w2 = curve.multiply(pow(u, -1, oracle.R), curve.add(g, curve.negate(w1)))
    return w1, w2


def conditions(claimed, witnesses, bind=True):
    r = oracle.evaluate(BOARD, claimed, witnesses, bind)
    return r.premature_accepts, r.claim1_false, r.claim2_false, r.bound_refuses, r.won


def play(path, *replacements):
    """Play one fresh game with a program file, as run_game.py does."""
    source = path.read_text(encoding="utf-8")
    for before, after in replacements:
        assert source.count(before) == 1, before
        source = source.replace(before, after)
    with tempfile.TemporaryDirectory() as folder:
        program = Path(folder) / "premature_batch.py"
        program.write_text(source, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):  # the starter prints what it received
            return run_game.play(run_game.load_program(program)(), "premature-batch")


class FixtureTests(unittest.TestCase):
    def test_known_tau_values_are_reproduced(self):
        self.assertEqual([curve.encode(p).hex() for p in BOARD.setup.g1], KNOWN["setup_g1"])
        self.assertEqual([curve.g2_encode(p).hex() for p in BOARD.setup.g2], KNOWN["setup_g2"])
        self.assertEqual(BOARD.setup.digest, KNOWN["setup_digest"])
        self.assertEqual(curve.encode(BOARD.commitment).hex(), KNOWN["commitment"])
        self.assertEqual([str(y) for y in BOARD.true_values], KNOWN["true_y"])
        self.assertEqual([curve.encode(w).hex() for w in HONEST], KNOWN["honest_w"])
        self.assertEqual(oracle.batch_weight(BOARD, FALSE), int(KNOWN["premature_u"]))
        self.assertEqual(oracle.batch_weight(BOARD, BOARD.true_values), int(KNOWN["honest_claims_u"]))
        self.assertEqual(oracle.batch_weight(BOARD, FALSE, FORGED), int(KNOWN["proof_bound_u"]))
        self.assertEqual(tuple(curve.encode(w).hex() for w in solve(BOARD, FALSE)), tuple(KNOWN["forged_w"]))
        result = oracle.evaluate(BOARD, FALSE, FORGED)
        self.assertEqual((result.won, result.premature_u, result.bound_u, result.alone),
                         (True, int(KNOWN["premature_u"]), int(KNOWN["proof_bound_u"]), (False, False)))

    def test_published_setup_values_are_reproduced(self):
        # The first three powers of the EIP-4844 setup. Nobody knows its tau, so only the arithmetic is checked here;
        # the page's test checks the same pair with a real pairing.
        g1 = [curve.decode(h(p)) for p in PUBLISHED["setup_g1"]]
        self.assertEqual([curve.encode(p).hex() for p in g1], PUBLISHED["setup_g1"])
        self.assertEqual(curve.encode(curve.G1).hex(), FIXTURE["generators"]["g1"])
        self.assertEqual(curve.g2_encode(curve.G2).hex(), FIXTURE["generators"]["g2"])
        digest = oracle.hashlib.sha256(b"".join(h(p) for p in PUBLISHED["setup_g1"] + PUBLISHED["setup_g2"])).hexdigest()
        self.assertEqual(digest, PUBLISHED["setup_digest"])
        board = oracle.Board(oracle.Setup(None, g1, None, digest), [3, 2, 1], oracle.msm(g1, [3, 2, 1]), (2, 5),
                             (11, 38), tuple(oracle.msm(g1, oracle.quotient([3, 2, 1], z)) for z in (2, 5)))
        self.assertEqual(curve.encode(board.commitment).hex(), PUBLISHED["commitment"])
        self.assertEqual([curve.encode(w).hex() for w in board.honest], PUBLISHED["honest_w"])
        claimed = tuple(int(y) for y in PUBLISHED["claimed_y"])
        self.assertEqual(claimed, (12, 40))
        self.assertEqual(oracle.batch_weight(board, claimed), int(PUBLISHED["premature_u"]))
        self.assertEqual(tuple(curve.encode(w).hex() for w in solve(board, claimed)), tuple(PUBLISHED["forged_w"]))

    def test_points_are_read_as_strictly_as_on_the_page(self):
        for row in FIXTURE["g1_encodings"]:
            if row["valid"]:
                self.assertEqual(curve.encode(curve.decode(h(row["hex"]))).hex(), row["hex"], row["case"])
            else:
                with self.assertRaises(ValueError, msg=row["case"]):
                    curve.decode(h(row["hex"]))


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        t1, t2 = BOARD.true_values
        self.assertEqual(conditions(FALSE, FORGED), (True, True, True, True, True))
        self.assertEqual(conditions(FALSE, HONEST), (False, True, True, True, False))
        first_true = (t1, FALSE[1])
        self.assertEqual(conditions(first_true, solve(BOARD, first_true)), (True, False, True, True, False))
        second_true = (FALSE[0], t2)
        self.assertEqual(conditions(second_true, solve(BOARD, second_true)), (True, True, False, True, False))
        self.assertEqual(conditions(FALSE, FORGED, bind=False), (True, True, True, False, False))
        # Without the weight (u = 1) the errors do not cancel.
        self.assertEqual(conditions(FALSE, solve(BOARD, FALSE, weight=1))[0], False)

    def test_titles_and_details_name_the_first_failure_as_the_page_does(self):
        t1, t2 = BOARD.true_values

        def said(claimed, witnesses, bind=True):
            r = oracle.explain(oracle.evaluate(BOARD, claimed, witnesses, bind))
            return f"{r.title}: {r.detail}"

        self.assertIn("opening 1 is refused (PAIRING_FAIL) and opening 2 is refused (PAIRING_FAIL)", said(FALSE, FORGED))
        self.assertTrue(said(FALSE, FORGED).startswith("Two false openings accepted together: "))
        self.assertTrue(said(FALSE, HONEST).startswith("The premature batch verifier refused your proof points: "))
        self.assertIn("for this u your proof points do not fit your two claimed values", said(FALSE, HONEST))
        self.assertTrue(said((t1, t2), HONEST).startswith("Both claims are true: "))
        self.assertTrue(said((t1, FALSE[1]), solve(BOARD, (t1, FALSE[1]))).startswith("Claim 1 is true: "))
        self.assertTrue(said((FALSE[0], t2), solve(BOARD, (FALSE[0], t2))).startswith("Claim 2 is true: "))
        self.assertTrue(said(FALSE, FORGED, bind=False).startswith("The proof-bound verifier accepted too: "))

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("premature-batch", BOARD).info()
        self.assertEqual(sorted(facts), ["commitment", "honest_w1", "honest_w2", "setup", "true_y1", "true_y2", "z1", "z2"])
        self.assertEqual([p.hex() for p in facts["setup"]], KNOWN["setup_g1"])
        self.assertEqual([int.from_bytes(facts[k], "big") for k in ("z1", "z2")], [int(z) for z in KNOWN["z"]])
        seen = json.dumps({k: [x.hex() for x in v] if isinstance(v, list) else v.hex() for k, v in facts.items()})
        for secret in [KNOWN["tau"], *KNOWN["coefficients"]]:
            self.assertNotIn(int(secret).to_bytes(32, "big").hex(), seen)
        boards = [oracle.new_board() for _ in range(3)]
        self.assertEqual(len({b.setup.digest for b in boards}), 3)
        self.assertEqual(len({tuple(b.coefficients) for b in boards}), 3)
        # The two points are drawn fresh in every game, from the whole range.
        draws = [oracle.draw_points() for _ in range(200)]
        self.assertGreater(len(set(draws)), 150)
        self.assertTrue(all(z1 != z2 and 1 <= min(z1, z2) and max(z1, z2) < oracle.POINT_LIMIT for z1, z2 in draws))
        self.assertGreater(max(max(d) for d in draws), 900)
        for board in boards:
            self.assertNotEqual(*board.points)
            self.assertTrue(all(1 <= z < oracle.POINT_LIMIT for z in board.points))
            self.assertEqual(board.setup.g1[0], curve.G1)
            for i in range(2):
                self.assertTrue(oracle.single_accepts(board, board.points[i], board.true_values[i], board.honest[i]))
                self.assertFalse(oracle.single_accepts(board, board.points[i], (board.true_values[i] + 1) % oracle.R, board.honest[i]))

    def test_wrong_answers_stop_the_game(self):
        def claimed():
            game = oracle.Game("premature-batch", BOARD)
            game.claim(*(oracle.scalar_bytes(y) for y in FALSE))
            return game

        w1, w2 = (h(w) for w in KNOWN["forged_w"])
        self.assertTrue(claimed().finish((w1, w2)).won)
        self.assertTrue(claimed().finish({"message": w1, "tag": w2}).won)
        for wrong in (None, 7, "w1", w1, [w1, w2], (w1,), (w1, w2, w2), {"message": w1}, {"message": w1, "tag": w2, "x": w1}):
            with self.assertRaisesRegex(TypeError, "return w1, w2"):
                claimed().finish(wrong)
        with self.assertRaisesRegex(TypeError, "w1 must be bytes"):
            claimed().finish({"message": 5, "tag": w2})
        with self.assertRaisesRegex(ValueError, "w2 must be exactly 48 bytes, but it has 47"):
            claimed().finish((w1, w2[1:]))
        broken = w1[:47] + bytes([w1[47] ^ 1])
        with self.assertRaisesRegex(ValueError, "w1 is not a point of G1"):
            claimed().finish((broken, w2))
        with self.assertRaisesRegex(ValueError, "w2 is not a point of G1"):
            claimed().finish((w1, bytes(48)))
        with self.assertRaisesRegex(RuntimeError, r"Call oracle\.claim\(y1, y2\) once"):
            oracle.Game("premature-batch", BOARD).finish((w1, w2))

    def test_wrong_calls_stop_the_game(self):
        point = h(KNOWN["forged_w"][0])
        one = (1).to_bytes(32, "big")
        facts = oracle.Game("premature-batch", BOARD).info()
        for empty in (None, [], ()):  # as on the page, these all mean "no argument"
            self.assertEqual(oracle.Game("premature-batch", BOARD).info(empty), facts)
        for name, arguments, message in (
            ("info", ("setup",), "nothing between the parentheses"),
            ("claim", (one,), r"oracle\.claim\(y1, y2\)"),
            ("claim", (one, one, one), r"oracle\.claim\(y1, y2\)"),
            ("claim", (one, one[1:]), "y2 must be 32 bytes, big-endian"),
            ("claim", (5, 6), "y1 must be 32 bytes"),
            ("claim", (b"\xff" * 32, one), "y1 must be below r"),
            ("claim", (one, curve.R.to_bytes(32, "big")), "y2 must be below r"),
            ("add", (point,), r"oracle\.add\(p, q\)"),
            ("add", (point, point[:47] + bytes([point[47] ^ 1])), "q is not a point of G1"),
            ("add", (point, "q"), "q must be bytes"),
            ("negate", (point, point), "p must be bytes"),
            ("negate", (), "p must be bytes"),
            ("multiply", (point, point), "The scalar must be 32 bytes"),
            ("multiply", (b"\xff" * 32, point), "The scalar must be below r"),
            ("multiply", (curve.R.to_bytes(32, "big"), point), "The scalar must be below r"),
            ("multiply", (one, point[:47]), "p must be exactly 48 bytes"),
        ):
            with self.assertRaisesRegex((TypeError, ValueError), message, msg=f"{name}{arguments!r:.40}"):
                getattr(oracle.Game("premature-batch", BOARD), name)(*arguments)
        game = oracle.Game("premature-batch", BOARD)
        p = curve.decode(point)
        self.assertEqual(game.add(point, point), curve.encode(curve.add(p, p)))
        self.assertEqual(game.negate(point), curve.encode(curve.negate(p)))
        self.assertEqual(game.multiply((5).to_bytes(32, "big"), point), curve.encode(curve.multiply(5, p)))
        self.assertEqual(game.multiply(bytes(32), point), b"\xc0" + bytes(47))
        # The point at infinity comes back in its one encoding, as on the page.
        infinity = b"\xc0" + bytes(47)
        self.assertEqual(game.add(point, game.negate(point)), infinity)
        self.assertEqual(game.negate(infinity), infinity)
        self.assertEqual(game.add(infinity, infinity), infinity)
        self.assertEqual(game.multiply((5).to_bytes(32, "big"), infinity), infinity)
        self.assertEqual(game.add(infinity, point), point)
        self.assertEqual(game.claim([oracle.scalar_bytes(y) for y in FALSE]), int(KNOWN["premature_u"]).to_bytes(32, "big"))

    def test_one_claim_and_one_limit_for_the_free_calls(self):
        # A program that claims again, hoping for a better weight, is stopped.
        game = oracle.Game("premature-batch", BOARD)
        game.claim(*(oracle.scalar_bytes(y) for y in FALSE))
        with self.assertRaisesRegex(RuntimeError, r"allows 1 oracle call, and your program made call number 2 \(oracle\.claim\)"):
            game.claim(*(oracle.scalar_bytes(y + 1) for y in FALSE))
        point = h(KNOWN["forged_w"][0])
        for name, arguments in {"info": (), "add": (point, point), "negate": (point,), "multiply": (bytes(32), point)}.items():
            game = oracle.Game("premature-batch", BOARD)
            getattr(game, name)(*arguments)
            for _ in range(oracle.HELPER_LIMIT - 1):
                game.info()
            with self.assertRaisesRegex(RuntimeError, "at most 64 calls", msg=name):
                getattr(game, name)(*arguments)
        self.assertEqual((oracle.HELPER_LIMIT, oracle.CLAIM_BUDGET, oracle.SETUP_DEGREE, oracle.POINT_LIMIT), (64, 1, 2, 1000))


class ProgramTests(unittest.TestCase):
    def test_solution_wins_fresh_games_and_the_control_and_starter_do_not(self):
        for _ in range(2):
            self.assertEqual(play(SOLUTION).title, "Two false openings accepted together")
            control = play(SOLUTION, (WEIGHT_LINE, "oracle.claim(scalar(y1), scalar(y2)); u = 1"))
            self.assertEqual((control.won, control.title), (False, "The premature batch verifier refused your proof points"))
            starter = play(STARTER)
            self.assertEqual((starter.won, starter.title), (False, "The premature batch verifier refused your proof points"))
        # The true values with the honest proofs pass both batch checks, and that is not a win.
        honest = play(STARTER, ("+ 1) % R", "+ 0) % R"), ("+ 2) % R", "+ 0) % R"))
        self.assertEqual((honest.won, honest.title), (False, "Both claims are true"))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for path, line in ((SOLUTION, "premature-batch: 2/2 wins"), (STARTER, "premature-batch: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
