import 'crypto-lab-hidden-bit/experiments/style.css'
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments'

import prematureBatchSolution from '../python/solutions/premature_batch.py?raw'
import prematureBatchStarter from '../python/starters/premature_batch.py?raw'
import {
  CLAIM_BUDGET,
  HELPER_LIMIT,
  POINT_BYTES,
  SCALAR_BYTES,
  createPrematureBatchChallenge,
  type BatchAnswer,
} from './challenge/premature-batch.js'

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function forge(oracle) { return { message: new Uint8Array(48), tag: new Uint8Array(48) }; }'

const API_HINT =
  `def forge(oracle) -> tuple[bytes, bytes]. oracle.info() returns a dictionary with "setup" (the points [1]G, [τ]G and [τ²]G), "commitment", "z1", "z2", "true_y1", "true_y2", "honest_w1" and "honest_w2". oracle.claim(y1, y2) fixes your two claimed values and returns the weight u. oracle.add(p, q), oracle.negate(p) and oracle.multiply(scalar, p) do the point arithmetic. A number travels as ${SCALAR_BYTES} bytes, big-endian; a point as ${POINT_BYTES} bytes.`

/** The shared quick reference says that forge returns m, t. Here it returns two proof points. */
const RETURN_SHAPE =
  `Return shape in this lab: <code>forge</code> returns your two proof points, <code>return w1, w2</code>, each a point of G1 as ${POINT_BYTES} bytes. Numbers travel as ${SCALAR_BYTES} bytes: <code>int.from_bytes(b, 'big')</code> reads one, and <code>(k % R).to_bytes(${SCALAR_BYTES}, 'big')</code> writes one.`

export const prematureBatch: StudentExercise<BatchAnswer> = {
  id: 'premature-batch',
  label: 'Two false openings that pass one early batch check',
  description:
    'A batch verifier checks two KZG openings with one pairing equation and a random weight u. The premature verifier draws u before it sees the proof points.',
  inputHint:
    `Return your two proof points w1 and w2 as bytes, ${POINT_BYTES} bytes each, in compressed form. End forge with: return w1, w2`,
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the premature batch verifier accepts your two openings, both claimed values are false, and the proof-bound batch verifier refuses the same openings. The result is about the two teaching verifiers of this lab. It says nothing about KZG itself or about a real proof system.',
  },
  card: {
    construction:
      'The commitment C = [p(τ)]G hides a secret polynomial p of degree 2. An opening says "p(z) = y" and carries one proof point W. To check two openings at once, the verifier draws a weight u from a hash and checks one equation: e(F1 + u·F2 + z1·W1 + u·z2·W2, [1]₂) = e(W1 + u·W2, [τ]₂), where Fi = C − yi·G. Here e is the pairing, G is the generator of the group G1, and [1]₂ and [τ]₂ are the generator of the second group G2 and τ times it. The premature verifier hashes the setup, C, the two points and the two values. The proof-bound verifier also hashes W1 and W2.',
    game:
      'You receive the public setup ([1]G, [τ]G and [τ²]G, never τ itself), the commitment, two opening points z1 and z2, the true values p(z1) and p(z2), and the honest proofs. You choose two false values and call oracle.claim(y1, y2), which returns u. Then you return two proof points W1 and W2.',
    budget:
      `You may call oracle.claim() ${CLAIM_BUDGET === 1 ? 'once' : `${CLAIM_BUDGET} times`} per game. info(), add(), negate() and multiply() are free, up to ${HELPER_LIMIT} calls together. You get one answer per game.`,
    predict:
      'Before you run anything, decide two things. Can one false opening pass the single-opening verifier on its own? And how often can a pair of false openings pass the premature batch check when you know u before you choose W1 and W2?',
    notes: [
      'The starter has two small helpers: num() turns 32 bytes into a Python int, and scalar() turns an int back into 32 bytes. R is the group order.',
      'Both claimed values must be false. The single-opening verifier from the exhibits above still refuses each of your openings on its own.',
    ],
    links: [
      { href: 'https://doi.org/10.1007/978-3-032-36694-8_24', label: 'The Last Challenge Attack on Fiat-Shamir in KZG-based SNARKs (the attack behind this exercise)' },
      { href: 'https://doi.org/10.1007/978-3-642-17373-8_11', label: 'Constant-Size Commitments to Polynomials and Their Applications (the KZG commitment)' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: prematureBatchStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: prematureBatchSolution,
    title: 'Make W1 + u·W2 equal G',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'You cannot multiply by τ, but the point [τ]G is public. So the program chooses W1 + u·W2 = G. Then the right side of the check is e(G, [τ]₂), which equals e([τ]G, [1]₂). With W2 = (G − W1)/u, the point in the left pairing becomes F1 + u·F2 + z2·G + (z1 − z2)·W1. Setting it equal to [τ]G gives W1 = ([τ]G − F1 − u·F2 − z2·G)/(z1 − z2). To divide a point by a number, multiply it by the inverse of that number mod r. The errors of the two false claims cancel only for this one weight u, so the program needs u before it chooses W1 and W2. The proof-bound verifier hashes W1 and W2 into its weight, so it draws a different weight. For that weight the errors do not cancel, and it refuses the same pair. Each opening alone is refused too.',
  },
  createGame: () => createPrematureBatchChallenge(),
}

export function mountPolynomialForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace')
  return mountStudentWorkspace(panel, {
    exercises: [prematureBatch],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make the premature batch verifier accept two false claims about one committed polynomial.',
    intro:
      'The last-challenge exhibit above built two false openings for you. Now you build them yourself in Python and measure how often it works. Your program chooses two false values, learns the weight that the premature verifier will use, and only then chooses its two proof points, so that the two errors cancel in that one weighted check. The proof-bound verifier hashes the proof points too, and it refuses the same answer.',
    rules:
      'Every game makes a new public setup from a fresh secret τ (tau), a new secret polynomial of degree 2 and two new opening points. You win a game when the premature batch verifier accepts your two openings, both claimed values are false, and the proof-bound batch verifier refuses the same openings. An exception, a wrong return type, a second claim, too many calls or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new setup and a new polynomial. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the oracle calls your program made and what they returned. The secret τ and the coefficients of the polynomial are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think a pair of false openings can pass the premature check, and how often the proof-bound check.',
        'Run the starter without changing it. It claims false values but returns the honest proofs. Explain why the premature verifier refuses them.',
        'Change the starter so that it claims the true values. Both verifiers accept the honest proofs, but you do not win. Explain why.',
        'Write the attack and compare your measured success with your prediction.',
        'Explain in one sentence why hashing W1 and W2 before drawing u stops this attack.',
      ],
      handIn: 'Hand in your program, the exported results and your sentence from the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'polynomial-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'polynomial-forge-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? ''
        if (text.startsWith('Return shapes:')) item.innerHTML = RETURN_SHAPE
        else if (text.includes("x.to_bytes(16, 'big')")) item.innerHTML = 'Compare bytes with <code>==</code>, never <code>is</code>.'
      }
    },
  })
}
