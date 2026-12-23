# Polynomial Forge

**KZG · IPA · FRI · Polynomial Commitment Schemes · BLS12-381**

A browser demo of the commitment layer underneath modern zero-knowledge proof systems. It commits
one polynomial three ways, steps the division that makes an opening proof exist at all, runs a real
multi-party powers-of-tau ceremony, and then shows two failures that leave every cryptographic check
green: a ceremony whose transcript verifies perfectly while every contributor keeps their toxic
waste, and a degree bound nobody enforced.

> **Not production cryptography — a teaching demo.**

**[Open the live demo →](https://systemslibrarian.github.io/crypto-lab-polynomial-forge/)**

---

## Curve status · Dec 2026

Reviewed **12 December 2026**. These entries record policy and advisory status. They do not disclose an attack.

### OFFICIAL ACTION

- **NSA · 2 December:** National Security Systems must accelerate their move to post-quantum cryptography. The advisory's inventory step flags elliptic curves other than **P-384 and P-521** for ECDH or ECDSA, and separately flags EdDSA and pairing-based cryptography. Those two exceptions apply to that inventory wording; they are not post-quantum protection. **RSA-3072 or P-384** are named as interim classical roots. [NSA press release][nsa] · [advisory, §§1–3][nsa-pdf]
- **Chrome · 3 December, clarified 11 December:** From **15 March 2027**, Chrome intends to reject chains to a **Chrome Root Store** root if **any CA key**, including an intermediate, uses **ECDSA P-256 (secp256r1)**. Affected sites will show a full-page certificate warning. Replacement chains must have no P-256 CA key; CNSA 1.0 compliance is preferred. **Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded.** Chrome recommends hybrid **X25519MLKEM768** and plans Merkle Tree Certificate support in early 2027. It identifies no specific finding behind this policy. [Chrome announcement][chrome] · [Root Program scope][chrome-scope]
- **Ethereum Foundation · 6 December:** “BN254 should now be treated as insecure, including against classical, non-quantum attackers.” The warning publishes no attack, cost, or security level. It states that Ethereum L1 and ordinary wallets are unaffected. [EF warning][ef]

### REPORTED

The **New York Times** reported on 7 December that an unnamed source described a weakness in a weaker form of elliptic-curve cryptography. The curve was not named. Neither AI lab has confirmed that detail. [Original report][nyt] · [NYT reporting republished by the Inquirer, 8 December][nyt-copy]

### NOT NAMED

**Anthropic and OpenAI's 5 December joint statement** says tests of unreleased models found weaknesses in some internet cryptography. It names no affected curve or algorithm. **secp256k1 and BLS12-381 are not named as affected curves in that statement or the EF warning.** “Not named” is not a security guarantee. [Joint statement][joint]

## What It Is

Three polynomial commitment schemes, all committing to the same polynomial over `Fr`, the scalar
field of BLS12-381:

| Scheme | Powers | Setup | Proof | Verify | Post-quantum |
|---|---|---|---|---|---|
| **KZG** (Kate–Zaverucha–Goldberg, 2010) | PLONK-style systems | trusted, universal | constant | constant — one pairing equation | no |
| **IPA** (inner-product argument; Bootle et al. 2016, Bünz et al. 2018) | Bulletproofs / Halo-style systems | transparent | logarithmic | linear | no |
| **FRI** (Ben-Sasson et al. 2018) | STARK-style systems | transparent | polylogarithmic | polylogarithmic | conjectured (hash-based) |

**The Challenge.** At the end of the page you write one attack yourself, in Python: two false
KZG openings whose errors cancel in a batch check that drew its weight before it saw the proof
points. The proof-bound verifier, which hashes the proof points too, refuses the same answer.

**The problem.** A proof about a computation gets turned into a handful of claims about
polynomials. Somebody has to make those claims short and checkable without handing over the
polynomial. That is what a polynomial commitment does, and it is why changing the commitment scheme
gives you a different proof system with the same logic — which is exactly what Halo (IPA under a
PLONK-shaped protocol) and the STARK family (FRI) are.

**The exact primitives.**

- **KZG on BLS12-381.** Commit `C = [p(τ)]₁ = Σ cᵢ·[τⁱ]₁`. Open at `z` with the quotient
  `q(X) = (p(X) − y)/(X − z)` and `π = [q(τ)]₁`. Verify `e(C − [y]₁, [1]₂) = e(π, [τ − z]₂)`.
  Degree bounds are enforced — when you switch them on — by the standard shifted-commitment check
  `e(C_shift, [1]₂) = e(C, [τ^(D−d)]₂)`.
- **Powers of tau**, multi-party, with Bowe–Gabizon–Miers proofs of knowledge
  (`e(s, [r]h) = e([r]s, h)`) and full geometric-series consistency
  (`e([τʲ]₁, [1]₂) = e([τʲ⁻¹]₁, [τ]₂)` for every `j`).
- **IPA** in the Bulletproofs/Halo form: generators from hash-to-curve on a public tag, `log₂(n)`
  folding rounds, `2·log₂(n)` group elements plus one scalar.
- **FRI** with a DEEP quotient, a coset evaluation domain, SHA-256 Merkle commitments over
  value pairs, and Fiat-Shamir challenges.

**Security model.** All three are implemented in their **binding, non-hiding** form. Hiding
variants add blinding terms. Binding depends on each concrete scheme's assumptions; a successful
example is not a security assessment. Hiding is not what this page is about and is named as out of scope
rather than left to be assumed. Randomness comes from the browser CSPRNG. Nothing is persisted and
there is no backend.

**Not production cryptography.** Real deployments batch openings across many polynomials, work in
Lagrange basis, use a fixed ceremony output, and run FRI with an NTT and a field-tuned hash. This
lab is coefficient-basis, single-opening, and written to be read. The FRI parameters are chosen so
the page responds instantly, and the soundness figure it prints is labelled a heuristic because
that is what it is.

**Where the crypto comes from.** BLS12-381 group and pairing arithmetic is `@noble/curves`
(dependency-free, and what the rest of this fleet uses; pinned `^2.4.0`, one release past its latest
independent audit, "at version 2.3.0, in Aug 2026, by [Trail of Bits]"); SHA-256 is `@noble/hashes`
(pinned `^2.3.0`, whose one independent audit is "at version 1.0.0, in Jan 2022, independently, by
[Cure53]"). The
pairing is not the teaching subject here — [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
takes it apart — so it comes from a library rather than being hand-rolled. **Everything above the
group operations is hand-rolled in `src/crypto/` and meant to be inspected**: the polynomial
division, the commitment and verification algebra, the degree-bound check, the ceremony and its
pairing checks, both attacks, the inner-product argument, and FRI.

---

## Exhibits

1. **Commit.** Edit the eight coefficients to change the polynomial. Their fixed-width encoding uses 256 bytes,
   and the compressed commitment uses 48 bytes. The commitment is a real
   multi-scalar multiplication against the ceremony's reference string.
2. **Open and verify — the mechanism.** The synthetic-division tableau for `(p(X) − y) ÷ (X − z)`,
   steppable row by row, with the remainder cell in plain sight. Change the claimed value and the
   remainder stops being zero in front of you; press verify and the real pairing agrees. Four
   tamper buttons then break a genuine proof four specific ways, one per failure code.
3. **The ceremony.** A real multi-party powers-of-tau run: each participant draws a factor,
   rescales every power in the exponent, and publishes a proof of knowledge. The transcript audit is
   a table of real pairing equations computed from the public record alone.
4. **Toxic waste (Attack 1).** Set every participant to keep their factor. The audit stays green,
   row for row, word for word. Then multiply the factors, recover τ, and forge an opening for any
   value you like — which the same verifier from Exhibit 2 accepts.
5. **The degree bound nobody checked (Attack 2).** An over-degree witness that hits every
   constraint point. Every KZG opening verifies, no failure code is available, and a standing
   `DEGREE_UNENFORCED` banner says so. Switch enforcement on and the same witness is refused with
   `DEGREE_EXCEEDED`.
6. **Three schemes, one polynomial.** All three measured in your browser on the same polynomial at
   the same opening point: setup type, commitment size, proof size, verifier cost, and
   post-quantum status.
7. **Why Groth16 is not on the list.** The contrast between a monolithic SNARK with a
   circuit-specific structured reference string and a polynomial-IOP-plus-commitment design.
8. **Challenge.** Build the two-opening batch forgery of the last-challenge exhibit in Python and
   measure how often it works over fresh games. See the next section.

---

## Challenge: two false openings that pass one early batch check

The panel after the last exhibit runs your Python program in the page (or on your own computer
with the Python kit, `polynomial-forge-python-kit.zip`). Every game makes a new public setup
from a fresh secret τ, a new secret polynomial p of degree 2 and two new opening points z1 and z2
(different whole numbers from 1 to 999).

- **What your program receives.** `oracle.info()` gives the setup points [1]G, [τ]G and [τ²]G
  (never τ), the commitment C, z1 and z2, the true values p(z1) and p(z2), and the honest proof
  points. `oracle.claim(y1, y2)` fixes your two claimed values, once per game, and returns the
  weight u that the premature batch verifier will use. `oracle.add`, `oracle.negate` and
  `oracle.multiply` do G1 arithmetic with the lab's own library; they are free, up to 64 calls
  together with `info()`. Numbers travel as 32 bytes, big-endian; points as 48 bytes.
- **What it returns.** `def forge(oracle) -> tuple[bytes, bytes]`: the two proof points
  `return w1, w2`.
- **How a game is won.** The premature batch verifier (`verifyBatch(srs, pair, false)` in
  `src/crypto/batch.ts`) accepts, both claimed values are false, and the proof-bound verifier
  (`verifyBatch(srs, pair, true)`) refuses the same two openings. Each opening alone is checked
  with `verify` and reported; for a false claim it fails unless someone knows τ. A second claim,
  a 65th free call, a malformed value, a missing claim or a wrong return type is an error, never
  a win.
- **Predicted results.** The worked solution chooses W1 + u·W2 = G, so that the right side of the
  check is the public point [τ]G, and solves for W1 and W2: 100% of games. The starter claims
  false values but returns the honest proofs: 0%. The control, the solution with u replaced by 1,
  wins 0%. Without u, a pair of proof points satisfies the weighted equation for at most one
  weight, so a program without the idea wins with probability about 2⁻²⁵⁴.
- **The kit.** `python/` holds the starter, the worked solution, `oracle.py` (an independent
  Python version of both verifiers), `run_game.py`, a plain-Python BLS12-381 module for this
  classroom game only, a fixture and its tests. The kit has no pairing: its referee made the
  setup, still knows τ, and checks each pairing equation e(X, [1]₂) = e(W, [τ]₂) in the
  equivalent form X = τ·W. It runs on Python 3.10 or newer with nothing to install.
- **Sources.** The lab's own `forgePrematureBatch` and the paper it follows, *The Last Challenge
  Attack on Fiat-Shamir in KZG-based SNARKs*,
  [doi:10.1007/978-3-032-36694-8_24](https://doi.org/10.1007/978-3-032-36694-8_24)
  ([ePrint 2024/398](https://eprint.iacr.org/2024/398)).

---

## When to Use It

**Use a polynomial commitment when** you need to prove statements about large amounts of data
succinctly — rollup validity proofs, verifiable computation, data-availability sampling (this is
what EIP-4844 blob commitments are), vector commitments, and verifiable secret sharing.

**Choose KZG when** proof size and verifier cost dominate and a universal ceremony is acceptable —
one ceremony serves every circuit up to its degree bound. **Choose IPA when** you cannot accept a
trusted setup and can afford linear verification. **Choose FRI when** you need a post-quantum
posture — conjectured, since FRI rests only on hash functions and no quantum attack beyond Grover's
generic speedup is known — or want no setup at all, and can afford proofs measured in tens of
kilobytes.

**Do NOT use this code for anything.** It is a teaching implementation: single-opening,
coefficient-basis, non-hiding, with FRI parameters chosen for page responsiveness rather than for a
security target. For real work use `c-kzg-4844`, `arkworks`, `halo2`, or `winterfell`.

**Do NOT use KZG at all** if you cannot point at a specific ceremony and say who ran it and why you
believe at least one participant destroyed their contribution. This setup assumption is necessary,
but binding also depends on the concrete curve and protocol assumptions, input validation, and
implementation. A verifying transcript does not establish secret destruction or current curve security.

**December 2026 scope.** This lab uses BLS12-381. It is **NOT NAMED** as affected in the Ethereum
Foundation's BN254 warning or the AI labs' joint statement. Non-naming is not a security guarantee.
The shared notice above separates the official warning, reporting, and what has not been named.

---

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-polynomial-forge/>**

You can: edit a polynomial and watch its commitment stay 48 bytes; step a synthetic division and
see why the remainder has to be zero; type a wrong value and have the real pairing reject it; break
a real proof four ways and see a different failure code for each; run a powers-of-tau ceremony with
one to six participants at three different degrees; make every participant dishonest and watch the
audit stay green; recover the trapdoor and forge an accepted proof of something false; run an
over-degree witness past a verifier that never checks degree; and measure all three schemes against
each other.

---

## What Can Go Wrong

This is the threat model, and most of it is on the page rather than in this file.

**A ceremony transcript cannot prove erasure (NEG-2).** Every check a powers-of-tau transcript
supports is a statement about published points: that a contribution is well-formed, that the
contributor knew their factor, that the finished SRS is powers of one τ. Erasure is a statement
about a value that is by construction not published, and about an event in the physical world.
Exhibit 4 runs the identical audit over an honest ceremony and a fully dishonest one and the output
is byte-for-byte the same. The mitigation is not a better check — it is more participants, so that
"at least one was honest and careful" becomes a cheap assumption. It is still an assumption about
people.

**Knowing τ destroys binding entirely, for everyone.** With τ known, the verification equation
stops being a test and becomes an equation you can solve: `π = (τ − z)⁻¹ · (C − [y]₁)` satisfies it
for any `y`. Read that right-hand side carefully — it is one subtraction and one scalar
multiplication on points the forger already has. It never extracts `p(τ)` from `C`, so it never
solves a discrete log, so **the forger does not need to know the committed polynomial at all**. A
commitment somebody else made, to data the forger has never seen, can be opened to any value at any
point. Exhibit 4 does exactly that, and `ceremony.test.ts` pins it with a test that forges against a
commitment whose polynomial is generated inside a closure and never handed to the forging code.

**A commitment binds a polynomial, not a statement about it (NEG-1).** Nothing in the KZG
verification equation mentions degree. A verifier that checks only openings has checked that the
committed polynomial passes through the constrained points and nothing else, and
`p(X) + Z(X)·h(X)` passes through exactly the same points for any `h`. Exhibit 5 is that attack.
**It does not break evaluation binding** — the cheating witness is a different polynomial with a
different commitment, and neither commitment opens to two values at one point. What is false is the
protocol's low-degree claim, one layer above. The mitigation is the shifted-commitment check, and
the reason it works is that the cheating prover cannot produce the input — which is exactly why it
has to be run.

**Fiat-Shamir binds only what it absorbs.** Both the IPA and FRI on this page are public-coin
protocols made non-interactive by hashing the transcript. Absorbing too little is the Frozen Heart
class of bug — see [Frozen Heart](https://systemslibrarian.github.io/crypto-lab-frozen-heart/).
`src/crypto/transcript.ts` length-prefixes every item so no two message sequences can collide.

**Structural checks before algebra.** A non-canonical scalar (a 32-byte value at or above `r`) or a
point on the curve but outside the prime-order subgroup that reached a pairing would be checking a
different statement than the one asked. The parser refuses both, and reports `MALFORMED_PROOF`
rather than a false `PAIRING_FAIL`.

**Failure codes.** `PAIRING_FAIL` · `POINT_MISMATCH` · `SETUP_MISMATCH` · `MALFORMED_PROOF` ·
`DEGREE_EXCEEDED`. Every one is reachable from the page, and `e2e/claims.spec.ts` asserts that the
set the page documents is exactly the set it can emit. `DEGREE_UNENFORCED` is deliberately **not**
a failure code: it is a standing banner about the verifier's configuration, because rendering the
omission as a rejection would misrepresent what a real verifier experiences, which is silence.

---

## Real-World Usage

- **EIP-4844 (Ethereum, 2024).** Blob commitments are KZG on BLS12-381, over a setup produced by a
  ceremony with more than 140,000 participants. This lab's KZG verification is pinned against all
  122 published `verify_kzg_proof` vectors from that specification, and against the mainnet
  ceremony output itself.
  [Kardas and Kiraz, ePrint 2026/3230](https://opencryptology.org/2026/3230) (6 December 2026 preprint)
  distinguish two requirements: at least one contributor must keep their secret private and erase
  it after use, and recovering the setup secret from the published data must remain computationally
  infeasible. The paper estimates costs under a weakened discrete-log assumption for Ethereum’s
  BLS12-381 setup; it does not demonstrate recovery. This is separate from the BN254 advisory above.
- **PLONK and its descendants** (Halo2, Plonky, Aztec, zkSync, Scroll) use KZG or IPA as the
  commitment under a polynomial IOP. Swapping the commitment is how Halo removed the trusted setup.
- **STARKs** (StarkWare, Miden, RISC Zero, Winterfell) use FRI, which is why
  their post-quantum security is conjectured rather than broken outright — it rests on hash functions,
  with no known quantum attack beyond Grover's generic speedup — and why their proofs are measured in
  tens or hundreds of kilobytes.
- **Verkle trees**, proposed for Ethereum state, are built from polynomial commitments rather than
  hashes precisely because the commitment is constant-size regardless of arity.

**Sources reviewed 15 November 2026:** the project listed above as Miden was announced in 2021 as
Polygon Miden; Polygon Labs said on 29 April 2025 that "Miden has been successfully incubated from the
Agglayer Breakout Program, spinning off into a $25 million seed round" ([Polygon blog](https://polygon.technology/blog/miden-raises-25m-from-a16z-crypto-1kx-and-hackvc-to-build-the-edge-blockchain)),
and the project now presents itself as Miden with no mention of Polygon ([miden.xyz](https://miden.xyz/)). FRI's post-quantum security is described here as conjectured, matching
[crypto-lab-stark-tower](https://systemslibrarian.github.io/crypto-lab-stark-tower/): hash-based, with no
known quantum attack beyond Grover, but not proved.

---

## Curve status sources

- [Curve status · Dec 2026 — shared dated notice and source links](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md).
- [Ethereum Foundation, BN254 security warning (6 December 2026)](https://blog.ethereum.org/2026/12/06/bn254-security-warning) — **OFFICIAL ACTION**; the warning does not name BLS12-381.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-polynomial-forge.git
cd crypto-lab-polynomial-forge
npm install
npm run dev          # http://localhost:5173/crypto-lab-polynomial-forge/
```

```bash
npm test             # the unit and KAT suite
npm run build        # tsc --noEmit && vite build
npx playwright install chromium
npm run test:a11y    # the WCAG 2.1 AA gate, against the production build
npm run test:claims  # the claims suite: does the page tell the truth
```

---

## Build & Verify

Vite + TypeScript, static, no backend. `npm test` runs the Python kit's **11 tests** and then
**324 unit tests** across 14 files.

**The Challenge.** `src/challenge/premature-batch.test.ts` (10 tests) reproduces a fixture computed
with py_ecc and Python's `hashlib`, including the first three powers of the published EIP-4844
setup, on which the real pairing accepts the false pair. `npm run test:challenge-mutations` applies
49 deliberate mistakes to the game, one at a time, and each is caught by a named test.
`e2e/challenge.spec.ts` (13 browser tests) runs the starter, the control and the worked solution
in the page and checks the panel with axe at three widths; `npm run test:claims` includes it. The
accessibility gate below also scans a finished and a stopped Challenge.

**Last-challenge batch exhibit.** The separate two-opening example implements the
linear system in [The Last Challenge Attack on Fiat-Shamir in KZG-based SNARKs](https://eprint.iacr.org/2024/398),
§4.1 equation (11), PDF page 10. It uses the current ceremony's public SRS with
`p(X) = 3 + 2X + X²`. Honest mode is the default. Attack mode changes both
values and solves for two proof points *after* the premature challenge: each
individual opening fails, but the weighted BLS12-381 pairing passes. The
proof-bound control hashes both witnesses before deriving its challenge and
rejects these same false openings. The attack never receives the setup secret.
This isolates the KZG batch mechanism; it does not implement the full PLONK
exploit or prove security of every repaired protocol.

Nine unit cases cover three independent setups, both solved group equations,
honest acceptance, individual rejection, proof-bound rejection, transcript
sensitivity, and malformed metadata. Browser assertions check displayed values
and verdicts, two point choices, and retirement after control or ceremony changes.
All four added rendering states are scanned at 1280px, 380px, and 280px.

**Known-answer tests.** `src/crypto/__vectors__/eip4844.json` pins the Ethereum EIP-4844 trusted
setup prefix and all **122 published `verify_kzg_proof` vectors**, recorded with the repository,
commit SHA, and URLs they were fetched from. `src/crypto/kat.test.ts` runs them, and it pins two
independent things:

1. **That the fixture is genuine.** The pinned G1 monomial powers are checked against the pinned G2
   powers by pairing — `e([τʲ]₁, [1]₂) = e([τʲ⁻¹]₁, [τ]₂)` for every power — so a transcription
   error cannot pass. That is a test of the data, before any test of the code.
2. **That this lab's verifier agrees with the reference implementation** on all 122 cases,
   including the tri-state distinction between `invalid` (well-formed, wrong) and `error`
   (malformed input, which must be refused before any algebra).

Then the lab's own commit/open/verify runs end to end against the mainnet SRS, so a bug anywhere in
the pipeline shows up as a failed pairing against Ethereum's ceremony rather than against our own.

**The accessibility gate.** `npm run test:a11y` scans the *production build* served by
`vite preview` for zero WCAG 2.1 A/AA violations, across every state the lab teaches, at desktop
and 380px width. It asserts axe's `incomplete` bucket as well as `violations`, computes contrast
arithmetically over composited surfaces, measures non-text (1.4.11) contrast against a ratchet
baseline that is currently empty, and checks reflow (1.4.10), which axe has no rule for at all. The
GitHub Pages deploy is blocked if any of it fails.

**The claims suite.** `npm run test:claims` checks that the page tells the truth: the division
tableau re-derived cell by cell from the inputs on screen, `remainder + y = p(z)`, the recovered
trapdoor recomputed as the product of the factors the page listed, the two negative claims asserted
as fixtures, every failure code reached through its own path, verdict retirement, and a no-op guard
that a re-selection does not retire a fresh result.

---

## Performance

Measured in-browser and reported on the page rather than quoted here, because the numbers are
whatever your machine does. The shapes are stable: a KZG proof is 112 bytes and verifies with one
two-pairing check; an IPA proof over 16 coefficients is 480 bytes and verifies with an n-sized
multi-scalar multiplication; a FRI proof at blowup 8 with 20 queries is about 22 KB and verifies in
polylogarithmic time. The ceremony costs one scalar multiplication per power per participant and
one pairing per power to audit, which is why the degree-128 option takes a few seconds and says so.

[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[nsa-pdf]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
[nsa-copy]: https://omb.report/downloads/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-national-security-systems-national-security-agency-central-security-service-press-relea/pdf
[chrome]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
[chrome-scope]: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
[ef]: https://blog.ethereum.org/2026/12/06/bn254-security-warning
[nyt]: https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html
[nyt-copy]: https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html
[joint]: https://www.anthropic.com/news/joint-statement-cryptography

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **KZG commitment construction.** Aniket Kate, Gregory M. Zaverucha, Ian Goldberg. Constant-Size Commitments to Polynomials and Their Applications. ASIACRYPT 2010, pp. 177–194, 2010. [doi:10.1007/978-3-642-17373-8_11](https://doi.org/10.1007/978-3-642-17373-8_11). The original polynomial-commitment construction paper.
- **Multi-party setup ceremony.** Eli Ben-Sasson, Alessandro Chiesa, Matthew Green, Eran Tromer, Madars Virza. Secure Sampling of Public Parameters for Succinct Zero Knowledge Proofs. IEEE Symposium on Security and Privacy 2015, pp. 287–304, 2015. [doi:10.1109/sp.2015.25](https://doi.org/10.1109/sp.2015.25). Shows how several parties can generate a SNARK's public parameters so that one honest party is enough, and warns that leaked setup randomness may let a malicious party produce convincing proofs of false statements: the trust model of the ceremony exhibit and the toxic-waste attack.
- **Degree binding missing from KZG.** Atsuki Momose, Sourav Das, Ling Ren. On the Security of KZG Commitment for VSS. ACM CCS 2023, pp. 2561–2575, 2023. [doi:10.1145/3576915.3623127](https://doi.org/10.1145/3576915.3623127). Points out that plain KZG does not guarantee that the committed polynomial has the claimed degree, and adds a degree-binding version under the strong Diffie-Hellman assumption: the gap behind the exhibit The degree bound nobody checked.
- **Last-challenge attack on KZG batching.** Oana Ciobotaru, Maxim Peter, Vesselin Velichkov. Short Paper: The Last Challenge Attack on Fiat-Shamir in KZG-based SNARKs. Lecture Notes in Computer Science, pp. 439–449, 2027; first published as IACR ePrint 2024/398, 2024. [doi:10.1007/978-3-032-36694-8_24](https://doi.org/10.1007/978-3-032-36694-8_24). The source of the last-challenge exhibit and the Challenge, in which a batch weight drawn before the proof points are fixed lets two false KZG openings pass one check; the page follows its linear-system attack (Section 4.1).
- **Weak Fiat-Shamir attacks.** Quang Dao, Jim Miller, Opal Wright, Paul Grubbs. Weak Fiat-Shamir Attacks on Modern Proof Systems. IEEE Symposium on Security and Privacy 2023, pp. 199–216, 2023. [doi:10.1109/sp46215.2023.10179408](https://doi.org/10.1109/sp46215.2023.10179408). Finds 30 weak Fiat-Shamir implementations across 12 proof systems and develops knowledge-soundness attacks on four of them, Bulletproofs and Plonk included: the same kind of mistake as the last-challenge exhibit, a challenge that does not hash everything it should.
- **Bulletproofs inner-product argument.** Benedikt Bünz, Jonathan Bootle, Dan Boneh, Andrew Poelstra, Pieter Wuille, Greg Maxwell. Bulletproofs: Short Proofs for Confidential Transactions and More. IEEE Symposium on Security and Privacy 2018, pp. 315–334, 2018. [doi:10.1109/sp.2018.00020](https://doi.org/10.1109/sp.2018.00020). Proofs of logarithmic size with no trusted setup and linear-time verification, building on Bootle et al. (EUROCRYPT 2016): the construction behind the IPA commitment that the three-scheme comparison measures.
- **Out-of-domain sampling in FRI (DEEP-FRI).** Eli Ben-Sasson, Lior Goldberg, Swastik Kopparty, Shubhangi Saraf. DEEP-FRI: Sampling Outside the Box Improves Soundness. ITCS 2020, pp. 5:1–5:32, 2020. [doi:10.4230/lipics.itcs.2020.5](https://doi.org/10.4230/lipics.itcs.2020.5). Has the verifier sample one point outside the evaluation domain and improves on the soundness of FRI: the out-of-domain opening point that the FRI row of the three-scheme comparison uses.
- **SHA-256 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining hash-function specification for the local component.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [Bulletproofs](https://systemslibrarian.github.io/crypto-lab-bulletproofs/)
- [STARK Tower](https://systemslibrarian.github.io/crypto-lab-stark-tower/)
- [SNARK Arena](https://systemslibrarian.github.io/crypto-lab-snark-arena/)
- [Frozen Heart](https://systemslibrarian.github.io/crypto-lab-frozen-heart/)
- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
