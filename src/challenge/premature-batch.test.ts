import { readFileSync } from 'node:fs'
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments'
import { describe, expect, it } from 'vitest'

import { forgePrematureBatch, verifyBatch } from '../crypto/batch.js'
import { G1, G2, bytesToHex, g1FromBytesStrict, g2FromBytesStrict, g1Mul, hexToBytes } from '../crypto/bls.js'
import { FR_ORDER, Fr, frToBytes } from '../crypto/fr.js'
import { srsDigest, verify, type Srs } from '../crypto/kzg.js'
import { polyEval } from '../crypto/poly.js'
import {
  CLAIM_BUDGET,
  HELPER_LIMIT,
  POINT_BYTES,
  POINT_LIMIT,
  SCALAR_BYTES,
  SETUP_DEGREE,
  createPrematureBatchChallenge,
  evaluateBatchForgery,
  explainBatchForgery,
  newBatchGame,
  prematureWeight,
  type BatchAnswer,
  type BatchGame,
  type BatchGameValues,
} from './premature-batch.js'

/** Values computed with py_ecc and hashlib in a separate script (see the fixture's "source"). */
interface FixtureCase {
  setup_g1: string[]; setup_g2: string[]; setup_digest: string; coefficients: string[]; z: string[]
  true_y: string[]; commitment: string; honest_w: string[]; claimed_y: string[]; premature_u: string
  forged_w: string[]; proof_bound_u: string; premature_weighted_witness: string; premature_weighted_claim: string
  honest_claims_u: string; tau?: string
}
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/premature-batch.json', import.meta.url), 'utf8'),
) as {
  known_tau: FixtureCase; published_setup: FixtureCase; generators: { g1: string; g2: string }
  g1_encodings: { case: string; hex: string; valid: boolean }[]
}

const big = (values: readonly string[]) => values.map((value) => BigInt(value))
const pair = (values: readonly string[]) => big(values) as unknown as [bigint, bigint]
const hex = (bytes: unknown) => bytesToHex(bytes as Uint8Array)
const num = (bytes: unknown) => BigInt(`0x${hex(bytes)}`)

function knownValues(): BatchGameValues {
  const known = fixture.known_tau
  return { tau: BigInt(known.tau!), coefficients: big(known.coefficients), points: pair(known.z) }
}

function publishedSrs(): Srs {
  const g1Powers = fixture.published_setup.setup_g1.map((h) => g1FromBytesStrict(hexToBytes(h)))
  const g2Powers = fixture.published_setup.setup_g2.map((h) => g2FromBytesStrict(hexToBytes(h)))
  return { maxDegree: SETUP_DEGREE, g1Powers, g2Powers, digest: srsDigest(g1Powers, g2Powers) }
}

function publishedValues(): BatchGameValues {
  return { srs: publishedSrs(), coefficients: big(fixture.published_setup.coefficients), points: pair(fixture.published_setup.z) }
}

const witnessesOf = (c: FixtureCase) => c.forged_w.map((h) => g1FromBytesStrict(hexToBytes(h))) as unknown as [typeof G1.BASE, typeof G1.BASE]

type Info = Record<'commitment' | 'z1' | 'z2' | 'true_y1' | 'true_y2' | 'honest_w1' | 'honest_w2', Uint8Array> & { setup: Uint8Array[] }
const info = async (game: StudentGame<BatchAnswer>): Promise<Info> => await game.oracles.info([]) as unknown as Info
const scalar = (k: bigint): Uint8Array => frToBytes(((k % FR_ORDER) + FR_ORDER) % FR_ORDER)

/**
 * The worked Python solution, step for step, through the same oracle calls. With `weightOne` it
 * pretends the weight is 1: the control, which is the solution without its key idea.
 */
async function playSolution(game: StudentGame<BatchAnswer>, { weightOne = false, offsets = [1n, 2n] } = {}) {
  const o = game.oracles
  const given = await info(game)
  const [G, tauG] = given.setup
  const z1 = num(given.z1)
  const z2 = num(given.z2)
  const y1 = Fr.add(num(given.true_y1), offsets[0]!)
  const y2 = Fr.add(num(given.true_y2), offsets[1]!)
  const drawn = num(await o.claim([scalar(y1), scalar(y2)]))
  const u = weightOne ? 1n : drawn
  const known = await o.add([await o.multiply([scalar(1n + u), given.commitment]), await o.multiply([scalar(-(y1 + u * y2 - z2)), G])])
  const w1 = await o.multiply([scalar(Fr.inv(Fr.sub(z1, z2))), await o.add([tauG, await o.negate(known)])])
  const w2 = await o.multiply([scalar(Fr.inv(u)), await o.add([G, await o.negate(w1)])])
  return game.finish(game.parseResult({ message: w1, tag: w2 }))
}

/** The starter: false claims, but the honest proofs. */
async function playStarter(game: StudentGame<BatchAnswer>, offsets: readonly [bigint, bigint] = [1n, 2n]) {
  const given = await info(game)
  await game.oracles.claim([scalar(num(given.true_y1) + offsets[0]), scalar(num(given.true_y2) + offsets[1])])
  return game.finish(game.parseResult({ message: given.honest_w1, tag: given.honest_w2 }))
}

/** The lab's own attack, for any two claims. */
function forgedFor(game: BatchGame, claimed: readonly [bigint, bigint]) {
  const claims = [0, 1].map((i) => ({
    commitment: game.commitment,
    proof: { ...game.honest[i]!, y: claimed[i]! },
  })) as unknown as Parameters<typeof forgePrematureBatch>[1]
  const forged = forgePrematureBatch(game.srs, claims)
  return [forged[0].proof.witness, forged[1].proof.witness] as const
}

describe('premature batch Challenge', () => {
  it('pins the limits, the setup size and what info() discloses', async () => {
    expect([SETUP_DEGREE, POINT_BYTES, SCALAR_BYTES, HELPER_LIMIT, CLAIM_BUDGET, POINT_LIMIT]).toEqual([2, 48, 32, 64, 1, 1000])
    const known = fixture.known_tau
    const given = await info(createPrematureBatchChallenge(knownValues()))
    expect(Object.keys(given).sort()).toEqual(['commitment', 'honest_w1', 'honest_w2', 'setup', 'true_y1', 'true_y2', 'z1', 'z2'])
    expect(given.setup.map(hex)).toEqual(known.setup_g1)
    expect(hex(given.commitment)).toBe(known.commitment)
    expect([num(given.z1), num(given.z2)]).toEqual(big(known.z))
    expect([given.z1.length, given.true_y1.length]).toEqual([32, 32])
    expect([num(given.true_y1), num(given.true_y2)]).toEqual(big(known.true_y))
    expect([hex(given.honest_w1), hex(given.honest_w2)]).toEqual(known.honest_w)
    // Neither tau nor a coefficient of the secret polynomial is anywhere in what the program sees.
    const seen = JSON.stringify(Object.values(given).flat().map(hex))
    for (const secret of [known.tau!, ...known.coefficients]) expect(seen).not.toContain(bytesToHex(frToBytes(BigInt(secret))))
  })

  it('reproduces the py_ecc fixture and the published EIP-4844 setup', () => {
    // Known tau: the setup, its digest, the weights and the weighted points.
    const known = fixture.known_tau
    const game = newBatchGame(knownValues())
    expect(game.srs.g1Powers.map((p) => p.toBytes()).map(hex)).toEqual(known.setup_g1)
    expect(game.srs.g2Powers.map((p) => p.toBytes()).map(hex)).toEqual(known.setup_g2)
    expect(game.srs.digest).toBe(known.setup_digest)
    expect(G1.BASE.toBytes()).toEqual(hexToBytes(fixture.generators.g1))
    expect(G2.BASE.toBytes()).toEqual(hexToBytes(fixture.generators.g2))
    expect(game.trueValues).toEqual(big(known.true_y))
    expect(game.honest.map((p) => hex(p.witness.toBytes()))).toEqual(known.honest_w)
    expect(prematureWeight(game, pair(known.claimed_y))).toBe(BigInt(known.premature_u))
    expect(prematureWeight(game, game.trueValues)).toBe(BigInt(known.honest_claims_u))
    const result = evaluateBatchForgery(game, pair(known.claimed_y), witnessesOf(known))
    expect(result).toMatchObject({ won: true, prematureU: BigInt(known.premature_u), boundU: BigInt(known.proof_bound_u) })
    const weighted = verifyBatch(game.srs, [0, 1].map((i) => ({ commitment: game.commitment, proof: { ...game.honest[i]!, y: BigInt(known.claimed_y[i]!), witness: witnessesOf(known)[i]! } })) as never, false)
    expect(hex(weighted.weightedWitness.toBytes())).toBe(known.premature_weighted_witness)
    expect(hex(weighted.weightedClaim.toBytes())).toBe(known.premature_weighted_claim)

    // The published Ethereum setup, whose tau nobody knows: the real pairing accepts the false pair.
    const published = fixture.published_setup
    const real = newBatchGame(publishedValues())
    expect(real.srs.digest).toBe(published.setup_digest)
    expect(real.trueValues).toEqual([11n, 38n])
    expect(hex(real.commitment.toBytes())).toBe(published.commitment)
    expect(real.honest.map((p) => hex(p.witness.toBytes()))).toEqual(published.honest_w)
    expect(prematureWeight(real, pair(published.claimed_y))).toBe(BigInt(published.premature_u))
    const onEthereum = evaluateBatchForgery(real, pair(published.claimed_y), witnessesOf(published))
    expect(onEthereum).toMatchObject({ prematureAccepts: true, claim1False: true, claim2False: true, boundRefuses: true, won: true })
    expect(onEthereum.boundU).toBe(BigInt(published.proof_bound_u))
    expect(onEthereum.alone.map((r) => (r.ok ? 'ok' : r.code))).toEqual(['PAIRING_FAIL', 'PAIRING_FAIL'])
    // The lab's own attack finds the same two points.
    expect(forgedFor(real, pair(published.claimed_y)).map((p) => hex(p.toBytes()))).toEqual(published.forged_w)
  })

  it('is won by the solution in fresh games and never by the starter, the honest proofs or weight one', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      expect(await playSolution(createPrematureBatchChallenge())).toMatchObject({ won: true, title: 'Two false openings accepted together' })
      expect(await playSolution(createPrematureBatchChallenge(), { weightOne: true }))
        .toMatchObject({ won: false, title: 'The premature batch verifier refused your proof points' })
      expect(await playStarter(createPrematureBatchChallenge()))
        .toMatchObject({ won: false, title: 'The premature batch verifier refused your proof points' })
      expect(await playStarter(createPrematureBatchChallenge(), [0n, 0n])).toMatchObject({ won: false, title: 'Both claims are true' })
    }
  })

  it('draws a new setup, polynomial and pair of points for every game', () => {
    const games = [newBatchGame(), newBatchGame(), newBatchGame()]
    const [first, second] = games
    expect(first!.srs.digest).not.toBe(second!.srs.digest)
    expect(first!.srs.g1Powers[1]!.equals(second!.srs.g1Powers[1]!)).toBe(false)
    expect(first!.coefficients).not.toEqual(second!.coefficients)
    expect(first!.commitment.equals(second!.commitment)).toBe(false)
    for (const game of games) {
      expect(game.srs.maxDegree).toBe(SETUP_DEGREE)
      expect(game.coefficients).toHaveLength(SETUP_DEGREE + 1)
      expect(game.srs.g1Powers[0]!.equals(G1.BASE)).toBe(true)
      expect(game.points[0]).not.toBe(game.points[1])
      for (const z of game.points) expect(z >= 1n && z < BigInt(POINT_LIMIT)).toBe(true)
      expect(game.trueValues).toEqual(game.points.map((z) => polyEval(game.coefficients, z)))
      game.honest.forEach((proof, i) => expect(verify(game.srs, game.commitment, game.points[i]!, game.trueValues[i]!, proof).ok).toBe(true))
    }
    // Across many games the points are not fixed.
    const points = new Set(Array.from({ length: 12 }, () => newBatchGame({ srs: first!.srs, coefficients: [1n, 2n, 3n] }).points.join(',')))
    expect(points.size).toBeGreaterThan(6)
  })

  it('needs premature acceptance, two false claims and a proof-bound refusal, each on its own', () => {
    const game = newBatchGame(knownValues())
    const [t1, t2] = game.trueValues
    const conditions = (claimed: readonly [bigint, bigint], witnesses: readonly [typeof G1.BASE, typeof G1.BASE], boundBindsWitnesses = true) => {
      const { prematureAccepts, claim1False, claim2False, boundRefuses, won } = evaluateBatchForgery(game, claimed, witnesses, { boundBindsWitnesses })
      return { prematureAccepts, claim1False, claim2False, boundRefuses, won }
    }
    const all = { prematureAccepts: true, claim1False: true, claim2False: true, boundRefuses: true, won: true }
    const falseClaims = [Fr.add(t1, 1n), Fr.add(t2, 2n)] as const
    expect(conditions(falseClaims, forgedFor(game, falseClaims))).toEqual(all)
    // The honest proofs do not fit false claims.
    expect(conditions(falseClaims, [game.honest[0].witness, game.honest[1].witness]))
      .toEqual({ ...all, prematureAccepts: false, won: false })
    // The same algebra also passes with one true claim, and that is not a win.
    const firstTrue = [t1, Fr.add(t2, 2n)] as const
    expect(conditions(firstTrue, forgedFor(game, firstTrue))).toEqual({ ...all, claim1False: false, won: false })
    const secondTrue = [Fr.add(t1, 1n), t2] as const
    expect(conditions(secondTrue, forgedFor(game, secondTrue))).toEqual({ ...all, claim2False: false, won: false })
    // A "proof-bound" verifier that leaves the proof points out of its hash accepts too, and that is not a win.
    expect(conditions(falseClaims, forgedFor(game, falseClaims), false)).toEqual({ ...all, boundRefuses: false, won: false })
  })

  it('names the first thing that went wrong in plain words', () => {
    const game = newBatchGame(knownValues())
    const [t1, t2] = game.trueValues
    const explain = (claimed: readonly [bigint, bigint], witnesses: readonly [typeof G1.BASE, typeof G1.BASE], boundBindsWitnesses = true) => {
      const { title, detail } = explainBatchForgery(evaluateBatchForgery(game, claimed, witnesses, { boundBindsWitnesses }))
      return `${title}: ${detail}`
    }
    const falseClaims = [Fr.add(t1, 1n), Fr.add(t2, 2n)] as const
    const won = explain(falseClaims, forgedFor(game, falseClaims))
    expect(won).toContain('Two false openings accepted together')
    expect(won).toContain('opening 1 is refused (PAIRING_FAIL) and opening 2 is refused (PAIRING_FAIL)')
    expect(won).toContain('drew a different weight and refused')
    expect(explain(falseClaims, [game.honest[0].witness, game.honest[1].witness])).toContain('for this u your proof points do not fit your two claimed values')
    expect(explain([t1, t2], [game.honest[0].witness, game.honest[1].witness])).toMatch(/^Both claims are true: .*different from true_y1 and true_y2/)
    expect(explain([t1, falseClaims[1]], forgedFor(game, [t1, falseClaims[1]]))).toMatch(/^Claim 1 is true/)
    expect(explain([falseClaims[0], t2], forgedFor(game, [falseClaims[0], t2]))).toMatch(/^Claim 2 is true/)
    expect(explain(falseClaims, forgedFor(game, falseClaims), false)).toMatch(/^The proof-bound verifier accepted too: .*must refuse/)
  })

  it('stops the game on a wrong answer shape, bad arguments or too many calls', async () => {
    const fresh = () => createPrematureBatchChallenge(knownValues())
    const point = hexToBytes(fixture.known_tau.forged_w[0]!)
    const claimed = async (game: StudentGame<BatchAnswer>) => {
      await game.oracles.claim([scalar(1n), scalar(2n)])
      return game
    }
    // The answer: a pair of 48-byte points, after one claim.
    const game = await claimed(fresh())
    expect(game.parseResult({ message: point, tag: point }).witnesses[0].toBytes()).toEqual(point)
    for (const wrong of [point, [point, point], [point, point, point], 7, 'w1', null, { message: point }, { message: point, tag: point, extra: point }]) {
      expect(() => game.parseResult(wrong)).toThrow(/return w1, w2/)
    }
    expect(() => game.parseResult({ message: 5, tag: point })).toThrow(/w1 must be bytes/)
    expect(() => game.parseResult({ message: point, tag: point.slice(1) })).toThrow(/w2 must be exactly 48 bytes, but it has 47/)
    const notPoint = point.slice()
    notPoint[47] ^= 1
    expect(() => game.parseResult({ message: notPoint, tag: point })).toThrow(/w1 is not a point of G1/)
    expect(() => game.parseResult({ message: point, tag: new Uint8Array(48) })).toThrow(/w2 is not a point of G1/)
    expect(() => fresh().parseResult({ message: point, tag: point })).toThrow(/Call oracle.claim\(y1, y2\) once/)
    // Points are read exactly as the kit reads them, case for case.
    for (const row of fixture.g1_encodings) {
      const read = () => game.parseResult({ message: hexToBytes(row.hex), tag: point })
      if (row.valid) expect(read, row.case).not.toThrow()
      else expect(read, row.case).toThrow(/w1 is not a point of G1/)
    }

    // info() takes nothing; claim() takes two canonical 32-byte values.
    await expect(fresh().oracles.info('setup')).rejects.toThrow(/nothing between the parentheses/)
    await expect(fresh().oracles.claim(scalar(1n))).rejects.toThrow(/oracle.claim\(y1, y2\)/)
    await expect(fresh().oracles.claim([scalar(1n), scalar(2n), scalar(3n)])).rejects.toThrow(/oracle.claim\(y1, y2\)/)
    await expect(fresh().oracles.claim([scalar(1n), scalar(2n).slice(1)])).rejects.toThrow(/y2 must be 32 bytes, big-endian/)
    await expect(fresh().oracles.claim([new Uint8Array(32).fill(0xff), scalar(2n)])).rejects.toThrow(/y1 must be below r/)
    const r = hexToBytes(FR_ORDER.toString(16).padStart(64, '0'))
    await expect(fresh().oracles.claim([scalar(1n), r])).rejects.toThrow(/y2 must be below r/)
    await expect(fresh().oracles.multiply([r, point])).rejects.toThrow(/The scalar must be below r/)
    await expect(fresh().oracles.claim([5, 6])).rejects.toThrow(/y1 must be 32 bytes/)

    // The helpers read points and scalars as strictly as the answer.
    await expect(fresh().oracles.add([point, notPoint])).rejects.toThrow(/q is not a point of G1/)
    await expect(fresh().oracles.add(point)).rejects.toThrow(/oracle.add\(p, q\)/)
    await expect(fresh().oracles.negate([point, point])).rejects.toThrow(/p must be bytes/)
    await expect(fresh().oracles.multiply([point, point])).rejects.toThrow(/The scalar must be 32 bytes/)
    await expect(fresh().oracles.multiply([new Uint8Array(32).fill(0xff), point])).rejects.toThrow(/The scalar must be below r/)
    await expect(fresh().oracles.multiply([scalar(2n), point.slice(0, 47)])).rejects.toThrow(/p must be exactly 48 bytes/)

    // The helpers compute with the lab's own group law.
    const helpers = fresh()
    const P = g1FromBytesStrict(point)
    expect(await helpers.oracles.add([point, point])).toEqual(P.add(P).toBytes())
    expect(await helpers.oracles.negate(point)).toEqual(P.negate().toBytes())
    expect(await helpers.oracles.multiply([scalar(5n), point])).toEqual(g1Mul(P, 5n).toBytes())
    expect(await helpers.oracles.multiply([scalar(0n), point])).toEqual(G1.ZERO.toBytes())

    // At most HELPER_LIMIT free calls, info() included.
    const busy = fresh()
    for (let call = 0; call < HELPER_LIMIT; call += 1) await busy.oracles.negate(point)
    await expect(busy.oracles.info([])).rejects.toThrow(/at most 64 calls/)
    // After an error the game is over.
    await expect(busy.oracles.negate(point)).rejects.toThrow(/ended/)
  })

  it('sends the point at infinity from every helper in its one encoding, as the kit does', async () => {
    // p + (-p) and -infinity are held by the curve library in a form that it refuses to encode.
    const game = createPrematureBatchChallenge(knownValues())
    const point = hexToBytes(fixture.known_tau.forged_w[0]!)
    const infinity = hexToBytes(`c0${'00'.repeat(47)}`)
    expect(await game.oracles.add([point, await game.oracles.negate(point)])).toEqual(infinity)
    expect(await game.oracles.negate(infinity)).toEqual(infinity)
    expect(await game.oracles.add([infinity, infinity])).toEqual(infinity)
    expect(await game.oracles.multiply([scalar(5n), infinity])).toEqual(infinity)
    expect(await game.oracles.add([infinity, point])).toEqual(point)
  })

  it('refuses a second claim, so a program cannot redraw the weight', async () => {
    // A program that claims, sees the weight, and claims again hoping for a better one.
    const game = createPrematureBatchChallenge()
    const given = await info(game)
    const first = await game.oracles.claim([scalar(num(given.true_y1) + 1n), scalar(num(given.true_y2) + 2n)])
    expect(first).toHaveLength(32)
    await expect(game.oracles.claim([scalar(num(given.true_y1) + 3n), scalar(num(given.true_y2) + 4n)]))
      .rejects.toThrow(/allows 1 oracle call, and your program made call number 2 \(oracle.claim\)/)
    await expect(game.oracles.info([])).rejects.toThrow(/ended/)
  })

  it('records both batch verdicts, both weights and each opening alone with the result', async () => {
    const known = fixture.known_tau
    const game = createPrematureBatchChallenge(knownValues())
    const u = await game.oracles.claim([scalar(BigInt(known.claimed_y[0]!)), scalar(BigInt(known.claimed_y[1]!))])
    expect(num(u)).toBe(BigInt(known.premature_u))
    const [w1, w2] = known.forged_w.map(hexToBytes)
    const outcome = await game.finish(game.parseResult({ message: w1, tag: w2 }))
    expect(outcome.won).toBe(true)
    expect(outcome.record).toEqual({
      exercise: 'premature-batch',
      z1: known.z[0], z2: known.z[1],
      true_y1: known.true_y[0], true_y2: known.true_y[1],
      claimed_y1: known.claimed_y[0], claimed_y2: known.claimed_y[1],
      w1: known.forged_w[0], w2: known.forged_w[1],
      premature_u: known.premature_u, proof_bound_u: known.proof_bound_u,
      premature_verifier: 'accept', proof_bound_verifier: 'refuse',
      opening_1_alone: 'PAIRING_FAIL', opening_2_alone: 'PAIRING_FAIL',
      claim_1_false: true, claim_2_false: true,
    })
    expect(outcome.queries.map((q) => q.method)).toEqual(['claim'])
  })
})

