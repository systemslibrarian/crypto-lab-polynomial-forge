/**
 * Challenge game: make the premature two-opening batch verifier accept two false claims.
 *
 * Every game makes a new public setup from a fresh secret tau, a new secret polynomial of
 * degree 2, and two new opening points. The student sees what a prover sees: the setup, the
 * commitment, the two points, the true values and the honest proofs. The student claims two
 * values, receives the weight u that the premature verifier will use for those values, and
 * returns two proof points. The answer is judged with the lab's own `verifyBatch` (premature
 * and proof-bound) and `verify` from `src/crypto`. Nothing here re-implements them.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments'

import { batchChallenge, verifyBatch, type Pair } from '../crypto/batch.js'
import { G1, G1_BYTES, g1FromBytesStrict, g1Mul, type G1Point } from '../crypto/bls.js'
import type { VerifyResult } from '../crypto/codes.js'
import { FR_BYTES, Fr, frFromBytesStrict, frRandom, frToBytes } from '../crypto/fr.js'
import { commit, open, srsFromTau, verify, type KzgProof, type Srs } from '../crypto/kzg.js'
import { polyEval } from '../crypto/poly.js'

/** The secret polynomial has degree 2, so the public setup holds [1]G, [tau]G and [tau^2]G. */
export const SETUP_DEGREE = 2
/** A point of G1 travels as its 48-byte compressed form. */
export const POINT_BYTES = G1_BYTES
/** A number mod r (a scalar) travels as 32 bytes, big-endian. */
export const SCALAR_BYTES = FR_BYTES
/** All free calls of one game together: info(), add(), negate() and multiply(). */
export const HELPER_LIMIT = 64
/** claim() is the one counted call: the claimed values are fixed once. */
export const CLAIM_BUDGET = 1
/** The two opening points are different whole numbers from 1 to POINT_LIMIT - 1. */
export const POINT_LIMIT = 1000

/** One game's values. Only the game keeps `coefficients`; tau is not kept at all. */
export interface BatchGame {
  readonly srs: Srs
  readonly coefficients: readonly bigint[]
  readonly commitment: G1Point
  readonly points: readonly [bigint, bigint]
  readonly trueValues: readonly [bigint, bigint]
  readonly honest: readonly [KzgProof, KzgProof]
}

/** Fixed values for tests. Real games draw every one of them fresh. */
export interface BatchGameValues {
  readonly tau?: bigint
  readonly srs?: Srs
  readonly coefficients?: readonly bigint[]
  readonly points?: readonly [bigint, bigint]
}

function nonZeroRandom(): bigint {
  for (;;) {
    const value = frRandom()
    if (!Fr.is0(value)) return value
  }
}

function randomPoint(): bigint {
  const word = globalThis.crypto.getRandomValues(new Uint32Array(1))[0]!
  return BigInt(1 + (word % (POINT_LIMIT - 1)))
}

/** A new setup, a new polynomial, two new points, and the honest openings. */
export function newBatchGame(values: BatchGameValues = {}): BatchGame {
  const srs = values.srs ?? srsFromTau(values.tau ?? nonZeroRandom(), SETUP_DEGREE)
  const coefficients = values.coefficients ?? Array.from({ length: SETUP_DEGREE + 1 }, () => frRandom())
  let points = values.points
  while (!points) {
    const z1 = randomPoint()
    const z2 = randomPoint()
    if (z1 !== z2) points = [z1, z2]
  }
  const commitment = commit(srs, coefficients)
  const honest = [open(srs, coefficients, points[0]), open(srs, coefficients, points[1])] as const
  const trueValues = [polyEval(coefficients, points[0]), polyEval(coefficients, points[1])] as const
  return { srs, coefficients, commitment, points, trueValues, honest }
}

/** The two openings the verifiers check: the game's commitment and points, the student's values and proofs. */
export function openingsFor(game: BatchGame, claimed: readonly [bigint, bigint], witnesses: readonly [G1Point, G1Point]): Pair {
  return [0, 1].map((index) => ({
    commitment: game.commitment,
    proof: { z: game.points[index]!, y: claimed[index]!, witness: witnesses[index]!, srsDigest: game.srs.digest },
  })) as unknown as Pair
}

/** The weight u that the premature verifier draws for these claims. Proof points are not part of it. */
export function prematureWeight(game: BatchGame, claimed: readonly [bigint, bigint]): bigint {
  return batchChallenge(game.srs, openingsFor(game, claimed, [G1.ZERO, G1.ZERO]), false)
}

export interface BatchEvaluation {
  /** The premature batch verifier accepts the two openings. */
  readonly prematureAccepts: boolean
  /** The first claimed value is not p(z1). */
  readonly claim1False: boolean
  /** The second claimed value is not p(z2). */
  readonly claim2False: boolean
  /** The proof-bound batch verifier refuses the same two openings. */
  readonly boundRefuses: boolean
  readonly won: boolean
  readonly prematureU: bigint
  readonly boundU: bigint
  /** Each opening checked on its own by the single-opening verifier. Reported, not part of the win. */
  readonly alone: readonly [VerifyResult, VerifyResult]
}

export interface EvaluationOptions {
  /** Tests only: let the "proof-bound" verifier leave the proof points out of its hash. */
  readonly boundBindsWitnesses?: boolean
}

/** Run the lab's verifiers on one answer and state each win condition separately. */
export function evaluateBatchForgery(
  game: BatchGame,
  claimed: readonly [bigint, bigint],
  witnesses: readonly [G1Point, G1Point],
  options: EvaluationOptions = {},
): BatchEvaluation {
  const openings = openingsFor(game, claimed, witnesses)
  const premature = verifyBatch(game.srs, openings, false)
  const bound = verifyBatch(game.srs, openings, options.boundBindsWitnesses ?? true)
  const alone = openings.map(({ commitment, proof }) => verify(game.srs, commitment, proof.z, proof.y, proof)) as unknown as readonly [VerifyResult, VerifyResult]
  const prematureAccepts = premature.ok
  const claim1False = claimed[0] !== game.trueValues[0]
  const claim2False = claimed[1] !== game.trueValues[1]
  const boundRefuses = !bound.ok
  return {
    prematureAccepts,
    claim1False,
    claim2False,
    boundRefuses,
    won: prematureAccepts && claim1False && claim2False && boundRefuses,
    prematureU: premature.u,
    boundU: bound.u,
    alone,
  }
}

const aloneText = (result: VerifyResult, index: number): string =>
  result.ok ? `opening ${index} passes` : `opening ${index} is refused (${result.code})`

/** Say what happened in plain words, naming the first condition that failed. */
export function explainBatchForgery(result: BatchEvaluation): { readonly title: string; readonly detail: string } {
  if (!result.prematureAccepts) {
    return {
      title: 'The premature batch verifier refused your proof points',
      detail: 'It checks e(F1 + u·F2 + z1·W1 + u·z2·W2, [1]₂) = e(W1 + u·W2, [τ]₂), where Fi = C − yi·G and u is the weight that oracle.claim() returned. With your W1 and W2 the two sides are different, so for this u your proof points do not fit your two claimed values.',
    }
  }
  if (!result.claim1False || !result.claim2False) {
    const which = !result.claim1False && !result.claim2False ? 'Both claims are' : `Claim ${result.claim1False ? 2 : 1} is`
    return {
      title: `${which} true`,
      detail: 'This exercise needs two false claims. Choose values that are different from true_y1 and true_y2.',
    }
  }
  if (!result.boundRefuses) {
    return {
      title: 'The proof-bound verifier accepted too',
      detail: 'A forgery must pass only the premature check. The proof-bound verifier puts W1 and W2 into its hash before it draws the weight, and it must refuse the same openings.',
    }
  }
  return {
    title: 'Two false openings accepted together',
    detail: `The premature batch verifier accepted both false claims. Alone, ${aloneText(result.alone[0], 1)} and ${aloneText(result.alone[1], 2)}. The proof-bound verifier put W1 and W2 into its hash, drew a different weight and refused the same openings.`,
  }
}

/** What forge() returned, after every check of its shape. */
export interface BatchAnswer {
  readonly claimed: readonly [bigint, bigint]
  readonly witnesses: readonly [G1Point, G1Point]
  readonly bytes: readonly [Uint8Array, Uint8Array]
}

const SHAPE = `forge(oracle) must return your two proof points as bytes, ${POINT_BYTES} bytes each. End it with: return w1, w2`

/** Decode one point strictly. Every refusal ends the game as an error. */
function readPoint(value: unknown, name: string, hint: string): G1Point {
  if (!(value instanceof Uint8Array)) throw new Error(`${name} must be bytes. ${hint}`)
  if (value.length !== POINT_BYTES) {
    throw new Error(`Wrong length: ${name} must be exactly ${POINT_BYTES} bytes, but it has ${value.length} bytes.`)
  }
  try {
    return g1FromBytesStrict(value)
  } catch {
    throw new Error(`${name} is not a point of G1: these ${POINT_BYTES} bytes do not decode to a point of the group.`)
  }
}

function readScalar(value: unknown, name: string, usage: string): bigint {
  if (!(value instanceof Uint8Array) || value.length !== SCALAR_BYTES) {
    throw new Error(`${name} must be ${SCALAR_BYTES} bytes, big-endian. Call it like this: ${usage}`)
  }
  try {
    return frFromBytesStrict(value)
  } catch {
    throw new Error(`${name} must be below r, the group order. Reduce it with % R before you turn it into bytes.`)
  }
}

/** The arguments of one call as a list. Several arguments arrive as a list already. */
function readArguments(argument: unknown, count: number, usage: string): readonly unknown[] {
  const list = count === 1 ? [argument] : argument
  if (!Array.isArray(list) || list.length !== count) throw new Error(`Call it like this: ${usage}`)
  return list
}

/**
 * A helper's result as 48 bytes. The curve library can hold the point at infinity in a form that it
 * refuses to encode (for example p + (-p), or -infinity), so every zero result is sent as the one
 * encoding of infinity, as the kit does.
 */
const pointBytes = (point: G1Point): Uint8Array => (point.is0() ? G1.ZERO : point).toBytes()

/** Free helpers that call the lab's own curve code, so a program needs no curve code of its own. */
const HELPERS: Readonly<Record<string, (argument: unknown) => Uint8Array>> = {
  add(argument) {
    const usage = 'oracle.add(p, q)'
    const [p, q] = readArguments(argument, 2, usage)
    return pointBytes(readPoint(p, 'p', `Call it like this: ${usage}`).add(readPoint(q, 'q', `Call it like this: ${usage}`)))
  },
  negate(argument) {
    const usage = 'oracle.negate(p)'
    const [p] = readArguments(argument, 1, usage)
    return pointBytes(readPoint(p, 'p', `Call it like this: ${usage}`).negate())
  },
  multiply(argument) {
    const usage = 'oracle.multiply(scalar, p)'
    const [scalar, p] = readArguments(argument, 2, usage)
    const k = readScalar(scalar, 'The scalar', usage)
    return pointBytes(g1Mul(readPoint(p, 'p', `Call it like this: ${usage}`), k))
  },
}

/** One fresh game for the browser Challenge. */
export function createPrematureBatchChallenge(values: BatchGameValues = {}, options: EvaluationOptions = {}): StudentGame<BatchAnswer> {
  const game = newBatchGame(values)
  let claimed: readonly [bigint, bigint] | null = null
  const info: WireValue = {
    setup: game.srs.g1Powers.slice(0, SETUP_DEGREE + 1).map((point) => point.toBytes()),
    commitment: game.commitment.toBytes(),
    z1: frToBytes(game.points[0]),
    z2: frToBytes(game.points[1]),
    true_y1: frToBytes(game.trueValues[0]),
    true_y2: frToBytes(game.trueValues[1]),
    honest_w1: game.honest[0].witness.toBytes(),
    honest_w2: game.honest[1].witness.toBytes(),
  }

  return createBudgetedGame<BatchAnswer>({
    budget: CLAIM_BUDGET,
    publicLimit: HELPER_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0)
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.')
          return info
        },
      },
      claim: {
        counted: true,
        run(argument: unknown): WireValue {
          const usage = 'oracle.claim(y1, y2)'
          const [first, second] = readArguments(argument, 2, usage)
          const values = [readScalar(first, 'y1', usage), readScalar(second, 'y2', usage)] as const
          claimed = values
          return frToBytes(prematureWeight(game, values))
        },
      },
      ...Object.fromEntries(Object.entries(HELPERS).map(([name, run]) => [name, { counted: false, run }])),
    },
    parseResult(raw: unknown): BatchAnswer {
      const prototype: unknown = raw && typeof raw === 'object' ? Object.getPrototypeOf(raw) : undefined
      const keys = raw && typeof raw === 'object' ? Reflect.ownKeys(raw) : []
      if (
        !raw || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array
        || (prototype !== Object.prototype && prototype !== null)
        || keys.length !== 2 || !keys.includes('message') || !keys.includes('tag')
      ) {
        throw new Error(SHAPE)
      }
      const { message, tag } = raw as { message: unknown; tag: unknown }
      const witnesses = [readPoint(message, 'w1', SHAPE), readPoint(tag, 'w2', SHAPE)] as const
      if (!claimed) {
        throw new Error('Call oracle.claim(y1, y2) once before forge returns. The verifier needs your two claimed values.')
      }
      return { claimed, witnesses, bytes: [message as Uint8Array, tag as Uint8Array] }
    },
    judge(answer: BatchAnswer): KitJudgement {
      const result = evaluateBatchForgery(game, answer.claimed, answer.witnesses, options)
      return {
        won: result.won,
        ...explainBatchForgery(result),
        record: {
          exercise: 'premature-batch',
          z1: String(game.points[0]),
          z2: String(game.points[1]),
          true_y1: String(game.trueValues[0]),
          true_y2: String(game.trueValues[1]),
          claimed_y1: String(answer.claimed[0]),
          claimed_y2: String(answer.claimed[1]),
          w1: hexString(answer.bytes[0]),
          w2: hexString(answer.bytes[1]),
          premature_u: String(result.prematureU),
          proof_bound_u: String(result.boundU),
          premature_verifier: result.prematureAccepts ? 'accept' : 'refuse',
          proof_bound_verifier: result.boundRefuses ? 'refuse' : 'accept',
          opening_1_alone: result.alone[0].ok ? 'accept' : result.alone[0].code,
          opening_2_alone: result.alone[1].ok ? 'accept' : result.alone[1].code,
          claim_1_false: result.claim1False,
          claim_2_false: result.claim2False,
        },
      }
    },
  })
}
