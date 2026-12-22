/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/premature-batch.ts';
export const testFile = 'src/challenge/premature-batch.test.ts';

const contract = 'pins the limits, the setup size and what info() discloses';
const fixture = 'reproduces the py_ecc fixture and the published EIP-4844 setup';
const fresh = 'is won by the solution in fresh games and never by the starter, the honest proofs or weight one';
const newGame = 'draws a new setup, polynomial and pair of points for every game';
const conditions = 'needs premature acceptance, two false claims and a proof-bound refusal, each on its own';
const explain = 'names the first thing that went wrong in plain words';
const errors = 'stops the game on a wrong answer shape, bad arguments or too many calls';
const redraw = 'refuses a second claim, so a program cannot redraw the weight';
const record = 'records both batch verdicts, both weights and each opening alone with the result';
const infinity = 'sends the point at infinity from every helper in its one encoding, as the kit does';

const WON = 'won: prematureAccepts && claim1False && claim2False && boundRefuses,';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'the premature verdict is ignored', owner: conditions,
    before: 'const prematureAccepts = premature.ok', after: 'const prematureAccepts = true' },
  { name: 'a true first claim counts as false', owner: conditions,
    before: 'const claim1False = claimed[0] !== game.trueValues[0]', after: 'const claim1False = true' },
  { name: 'a true second claim counts as false', owner: conditions,
    before: 'const claim2False = claimed[1] !== game.trueValues[1]', after: 'const claim2False = true' },
  { name: 'the proof-bound verdict is ignored', owner: conditions,
    before: 'const boundRefuses = !bound.ok', after: 'const boundRefuses = true' },
  { name: 'premature acceptance is dropped from the win', owner: conditions,
    before: WON, after: 'won: claim1False && claim2False && boundRefuses,' },
  { name: 'the first false claim is dropped from the win', owner: conditions,
    before: WON, after: 'won: prematureAccepts && claim2False && boundRefuses,' },
  { name: 'the second false claim is dropped from the win', owner: conditions,
    before: WON, after: 'won: prematureAccepts && claim1False && boundRefuses,' },
  { name: 'the proof-bound refusal is dropped from the win', owner: conditions,
    before: WON, after: 'won: prematureAccepts && claim1False && claim2False,' },

  // The two verifiers and the weight they draw.
  { name: 'the proof-bound verifier leaves the proof points out', owner: fresh,
    before: 'options.boundBindsWitnesses ?? true', after: 'options.boundBindsWitnesses ?? false' },
  { name: 'the premature verifier hashes the proof points too', owner: fresh,
    before: 'const premature = verifyBatch(game.srs, openings, false)', after: 'const premature = verifyBatch(game.srs, openings, true)' },
  { name: 'claim() returns a weight from another transcript', owner: fixture,
    before: 'openingsFor(game, claimed, [G1.ZERO, G1.ZERO]), false)', after: 'openingsFor(game, claimed, [G1.ZERO, G1.ZERO]), true)' },
  { name: 'claim() returns the weight for the values swapped', owner: fresh,
    before: 'return frToBytes(prematureWeight(game, values))', after: 'return frToBytes(prematureWeight(game, [values[1], values[0]]))' },
  { name: 'the judge uses other values than the claimed ones', owner: fresh,
    before: 'claimed = values', after: 'claimed = [values[0], values[0]]' },
  { name: 'the openings use another commitment', owner: fixture,
    before: 'commitment: game.commitment,\n    proof:', after: 'commitment: game.srs.g1Powers[1]!,\n    proof:' },
  { name: 'each opening alone is checked with the true value', owner: record,
    before: 'verify(game.srs, commitment, proof.z, proof.y, proof)', after: 'verify(game.srs, commitment, proof.z, game.trueValues[0], proof)' },
  { name: 'the true values come from the wrong point', owner: fixture,
    before: 'polyEval(coefficients, points[1])]', after: 'polyEval(coefficients, points[0])]' },

  // What every game draws fresh.
  { name: 'every game has the same tau', owner: newGame,
    before: 'values.tau ?? nonZeroRandom()', after: 'values.tau ?? 7n' },
  { name: 'every game has the same polynomial', owner: newGame,
    before: 'Array.from({ length: SETUP_DEGREE + 1 }, () => frRandom())', after: 'Array.from({ length: SETUP_DEGREE + 1 }, () => 5n)' },
  { name: 'the points come from a tiny range', owner: newGame,
    before: 'return BigInt(1 + (word % (POINT_LIMIT - 1)))', after: 'return BigInt(1 + (word % 2))' },
  { name: 'the points leave their range', owner: newGame,
    before: 'return BigInt(1 + (word % (POINT_LIMIT - 1)))', after: 'return BigInt(1 + (word % (10 * POINT_LIMIT)))' },
  { name: 'the two points may be equal', owner: newGame,
    before: 'if (z1 !== z2) points = [z1, z2]', after: 'points = [z1, z1]' },

  // What info() discloses, and the constants the page states.
  { name: 'the setup loses its last point', owner: contract,
    before: 'game.srs.g1Powers.slice(0, SETUP_DEGREE + 1)', after: 'game.srs.g1Powers.slice(0, SETUP_DEGREE)' },
  { name: 'info() shows another commitment', owner: contract,
    before: 'commitment: game.commitment.toBytes(),', after: 'commitment: G1.BASE.toBytes(),' },
  { name: 'info() shows z1 twice', owner: contract,
    before: 'z2: frToBytes(game.points[1]),', after: 'z2: frToBytes(game.points[0]),' },
  { name: 'info() shows the wrong true value', owner: contract,
    before: 'true_y1: frToBytes(game.trueValues[0]),', after: 'true_y1: frToBytes(game.trueValues[1]),' },
  { name: 'info() shows the wrong honest proof', owner: contract,
    before: 'honest_w2: game.honest[1].witness.toBytes(),', after: 'honest_w2: game.honest[0].witness.toBytes(),' },
  { name: 'a larger polynomial than the page says', owner: contract,
    before: 'export const SETUP_DEGREE = 2', after: 'export const SETUP_DEGREE = 3' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const HELPER_LIMIT = 64', after: 'export const HELPER_LIMIT = 65' },
  { name: 'more claims than the page says', owner: contract,
    before: 'export const CLAIM_BUDGET = 1', after: 'export const CLAIM_BUDGET = 2' },
  { name: 'a wider point range than the page says', owner: contract,
    before: 'export const POINT_LIMIT = 1000', after: 'export const POINT_LIMIT = 2000' },

  // The limits of one game.
  { name: 'the free-call limit is not enforced', owner: errors,
    before: 'publicLimit: HELPER_LIMIT,', after: 'publicLimit: HELPER_LIMIT + 1,' },
  { name: 'a second claim is allowed', owner: redraw,
    before: 'budget: CLAIM_BUDGET,', after: 'budget: CLAIM_BUDGET + 1,' },
  { name: 'claim() is a free call', owner: redraw,
    before: 'counted: true,', after: 'counted: false,' },

  // Wrong values must be errors, never losses or wins.
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw', after: 'if (false && !empty) throw' },
  { name: 'a scalar of the wrong length is read anyway', owner: errors,
    before: 'if (!(value instanceof Uint8Array) || value.length !== SCALAR_BYTES) {', after: 'if (!(value instanceof Uint8Array) || value.length === 0) {' },
  { name: 'a scalar at or above r becomes zero', owner: errors,
    before: '    throw new Error(`${name} must be below r', after: '    return 0n\n    throw new Error(`${name} must be below r' },
  { name: 'a short point is not named as too short', owner: errors,
    before: 'if (value.length !== POINT_BYTES) {', after: 'if (value.length > POINT_BYTES) {' },
  { name: 'bytes that are not a point become the generator', owner: errors,
    before: '    throw new Error(`${name} is not a point of G1', after: '    return G1.BASE\n    throw new Error(`${name} is not a point of G1' },
  { name: 'an answer with extra keys is accepted', owner: errors,
    before: '|| keys.length !== 2 ||', after: '||' },
  { name: 'an answer without a claim is judged', owner: errors,
    before: 'if (!claimed) {', after: 'if (false) {' },
  { name: 'a call with too many arguments is read anyway', owner: errors,
    before: 'list.length !== count', after: 'list.length < count' },
  { name: 'add() subtracts', owner: errors,
    before: ".add(readPoint(q, 'q',", after: ".subtract(readPoint(q, 'q'," },
  { name: 'negate() doubles', owner: errors,
    before: '.negate())', after: '.double())' },
  { name: 'a helper result at infinity is encoded as the library holds it', owner: infinity,
    before: '(point.is0() ? G1.ZERO : point).toBytes()', after: 'point.toBytes()' },
  { name: 'multiply() is off by one', owner: errors,
    before: "g1Mul(readPoint(p, 'p', `Call it like this: ${usage}`), k)", after: "g1Mul(readPoint(p, 'p', `Call it like this: ${usage}`), k + 1n)" },

  // The words the student reads, and the record.
  { name: 'one true claim is not explained', owner: explain,
    before: 'if (!result.claim1False || !result.claim2False) {', after: 'if (!result.claim1False && !result.claim2False) {' },
  { name: 'the wrong claim is named', owner: explain,
    before: '`Claim ${result.claim1False ? 2 : 1} is`', after: '`Claim ${result.claim1False ? 1 : 2} is`' },
  { name: 'the record swaps the premature verdict', owner: record,
    before: "premature_verifier: result.prematureAccepts ? 'accept' : 'refuse',", after: "premature_verifier: result.prematureAccepts ? 'refuse' : 'accept'," },
  { name: 'the record shows the premature weight twice', owner: record,
    before: 'proof_bound_u: String(result.boundU),', after: 'proof_bound_u: String(result.prematureU),' },
];
