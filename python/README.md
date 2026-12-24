# Polynomial Forge Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-polynomial-forge/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/premature_batch.py` and read it. It reads what the game gives you, claims two
   false values and receives the weight u. The last step, choosing the two proof points, is yours.
2. Run it. It returns the honest proofs, which fit the true values and not your claims, so it
   wins no games yet.

   ```sh
   python3 run_game.py starters/premature_batch.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

A KZG commitment C = [p(τ)]G hides a secret polynomial p of degree 2. An opening says
"p(z) = y" and carries one proof point W. To check two openings at once, a batch verifier draws
a weight u from a hash and checks one equation with a pairing e:

    e(F1 + u·F2 + z1·W1 + u·z2·W2, [1]2) = e(W1 + u·W2, [τ]2),   where Fi = C − yi·G

Here G is the generator of the group G1, and [1]2 and [τ]2 are the generator of the second group
G2 and τ times it.

- The **premature** batch verifier hashes the setup, C, the two points and the two claimed
  values. It does not hash W1 and W2.
- The **proof-bound** batch verifier hashes the same values and also W1 and W2.

Every game makes a new public setup from a fresh secret τ (tau), a new secret polynomial and two
new opening points z1 and z2 (different whole numbers from 1 to 999). You never get τ, only the
points [1]G, [τ]G and [τ²]G.

| Your program receives | It must return |
| --- | --- |
| `oracle.info()["setup"]`: the list [1]G, [τ]G, [τ²]G, 48 bytes each | `w1`, your proof point for z1, 48 bytes |
| `oracle.info()["commitment"]`: C, 48 bytes | `w2`, your proof point for z2, 48 bytes |
| `oracle.info()["z1"]`, `["z2"]`: the two opening points | |
| `oracle.info()["true_y1"]`, `["true_y2"]`: the true values p(z1) and p(z2) | |
| `oracle.info()["honest_w1"]`, `["honest_w2"]`: the honest proof points | |

End `forge` with `return w1, w2`.

`oracle` is the object that your program receives. A number (a scalar, mod r) travels as 32 bytes,
big-endian; a point of G1 travels as 48 bytes in compressed form. `R` in the starter is r, the
number of points in G1. The starter has `num(b)` to read 32 bytes as an int and `scalar(k)` to
write an int as 32 bytes.

| Method | What it does |
| --- | --- |
| `oracle.claim(y1, y2)` | fixes your two claimed values and returns the weight u of the premature verifier, 32 bytes; once per game |
| `oracle.add(p, q)` | the point p + q |
| `oracle.negate(p)` | the point −p |
| `oracle.multiply(scalar, p)` | the point scalar · p; the scalar is 32 bytes and below r |

You win a game when

1. the premature batch verifier accepts your two openings (C, z1, y1, W1) and (C, z2, y2, W2),
2. your first claimed value y1 is not the true value p(z1),
3. your second claimed value y2 is not the true value p(z2), and
4. the proof-bound batch verifier refuses the same two openings.

The fourth condition turns the defence on: a verifier that hashes the proof points before it
draws the weight. Each opening alone is also checked with the single-opening verifier and
reported. Without τ, a false claim cannot pass that check.

You may call `oracle.claim()` once. `info()`, `add()`, `negate()` and `multiply()` are free, up
to 64 calls together. A second claim, a 65th free call, a value of the wrong size, bytes that are
not a point of G1, a missing claim or a wrong return value stops the game as an error, never as a
win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## How this kit checks a pairing

The page checks each pairing equation e(X, [1]2) = e(W, [τ]2) with a real pairing. This kit has
no pairing. Its referee made the setup itself, so it still knows τ, and it checks X = τ·W in G1
instead. For points of G1 the two checks are true or false together. τ never reaches your
program, and the free helpers never multiply by it.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the setup, the two batch verifiers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the curve code (`bls12_381.py`) and small byte helpers. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The verifiers here are small teaching programs. This exercise says nothing about KZG itself or
about a real proof system. A real protocol must hash everything that the prover sends, proof
points included, before it draws a challenge.
