import './style.css'
import { curveStatusNotice, curveStatusSources, failureCodeCard, heroSection, introCard, scopeCard } from './ui/intro.js'
import { actCommit } from './ui/act-commit.js'
import { actOpen } from './ui/act-open.js'
import { actCeremony, actToxic } from './ui/act-ceremony.js'
import { actDegree } from './ui/act-degree.js'
import { actBatch } from './ui/act-batch.js'
import { actCompare, actGroth16 } from './ui/act-compare.js'
import { invalidCoefficients, invalidPoint, subscribe } from './ui/state.js'
import { el } from './ui/dom.js'
import { mountPolynomialForgeChallenge } from './student-challenge.js'

const found = document.querySelector<HTMLDivElement>('#app')
if (!found) throw new Error('App root #app was not found.')
const root: HTMLDivElement = found

/**
 * Everything is built synchronously and mounted in one go.
 *
 * The heavy work - the ceremony and its pairing audit - happens while the
 * modules above initialise, so by the time anything is in the document the page
 * is in its real, final, shipped state. Nothing is revealed later by an
 * animation, nothing is parked at opacity 0, and there is no window in which an
 * automated scan could read an empty container and call it a pass.
 *
 * `data-app-ready` on <html> is the signal the accessibility and claims suites
 * wait on, so they cannot race the first render.
 */
function mount(): void {
  const opening = actOpen()
  const comparison = actCompare()
  const toxic = actToxic()
  subscribe(() => {
    opening.hidden = invalidCoefficients()
    comparison.hidden = toxic.hidden = invalidCoefficients() || invalidPoint()
  })
  // The exhibits, in page order, with the ids the exhibit strip links to and its short titles.
  const exhibits: [HTMLElement, string, string][] = [
    [actCommit(), 'act-commit', 'Commit'],
    [opening, 'act-open', 'Open and verify'],
    [actCeremony(), 'act-ceremony', 'The ceremony'],
    [toxic, 'act-toxic', 'Toxic waste'],
    [actDegree(), 'act-degree', 'The degree bound nobody checked'],
    [actBatch(), 'batch-act', 'The last challenge'],
    [comparison, 'act-compare', 'Three schemes, one polynomial'],
    [actGroth16(), 'act-groth16', 'Why Groth16 is not on this list'],
  ]
  for (const [section, id] of exhibits) section.id = id
  const strip = exhibitStrip(exhibits.map(([, id, title]) => [id, title]))
  const main = el('main', { id: 'main', 'aria-label': 'Polynomial Forge' }, [
    heroSection(),
    challengeCallout(),
    strip,
    curveStatusNotice(),
    introCard(),
    scopeCard(),
    ...exhibits.map(([section]) => section),
    failureCodeCard(),
    curveStatusSources(),
  ])
  root.appendChild(main)
  // The Challenge comes after every exhibit, after <main>; Further reading, Related demos and the
  // verse follow it in index.html. It is built once and never drawn again, so a student's program
  // is never thrown away.
  const challenge = el('section', { id: 'challenge', class: 'challenge-shell', 'aria-label': 'Challenge' })
  root.appendChild(challenge)
  mountPolynomialForgeChallenge(challenge)
  openChallengeLinks(challenge)
  followStrip(strip)
  document.documentElement.dataset.appReady = 'true'
}

/** The link to the Challenge, directly after the hero. */
function challengeCallout(): HTMLElement {
  return el('aside', { class: 'challenge-callout', 'aria-label': 'Student challenge' }, [
    el('a', { href: '#challenge', text: '🎯 Challenge — write your own attack in Python and measure it →' }),
  ])
}

/**
 * The exhibit strip: one numbered link per exhibit, then the Challenge. The number is hidden from
 * screen readers, so each link is named by its title alone.
 */
function exhibitStrip(items: [string, string][]): HTMLElement {
  const links = [...items, ['challenge', 'Challenge'] as [string, string]].map(([id, title], i) =>
    el('li', {}, [
      el('a', { class: 'exhibit-strip-item', href: `#${id}` }, [
        el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true', text: String(i + 1).padStart(2, '0') }),
        ` ${title}`,
      ]),
    ]),
  )
  return el('nav', { class: 'exhibit-strip', 'aria-label': 'Exhibits' }, [el('ol', { role: 'list' }, links)])
}

/** Mark the strip link of the exhibit under the top bar, so its cell is underlined. */
function followStrip(strip: HTMLElement): void {
  const links = [...strip.querySelectorAll<HTMLAnchorElement>('a.exhibit-strip-item')]
  const targets = links.map((link) => document.getElementById(link.hash.slice(1)))
  let frame = 0
  const update = (): void => {
    frame = 0
    // A strip link lands its exhibit about 1rem under the bar (scroll-margin-top), so allow 3rem.
    const line = (document.querySelector('.cl-topbar')?.getBoundingClientRect().bottom ?? 0) + 48
    let current = -1
    targets.forEach((target, i) => {
      if (target && target.getClientRects().length > 0 && target.getBoundingClientRect().top <= line) current = i
    })
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'true')
      else link.removeAttribute('aria-current')
    })
  }
  window.addEventListener('scroll', () => {
    if (!frame) frame = requestAnimationFrame(update)
  }, { passive: true })
  update()
}

/** The section is built by script, so a link to it is followed again once it exists. */
function openChallengeLinks(challenge: HTMLElement): void {
  const open = (): void => {
    // Earlier Challenge links in the Crypto Lab catalog used these two names.
    if (location.hash === '#student-adversary' || location.hash === '#attack-challenge') {
      history.replaceState(null, '', `${location.pathname}${location.search}#challenge`)
    }
    if (location.hash === '#challenge') challenge.scrollIntoView({ block: 'start' })
  }
  open()
  window.addEventListener('hashchange', open)
}

try {
  mount()
} catch (err) {
  // A failure here means no cryptography ran at all, so say so loudly rather
  // than leaving an empty page that looks like a slow load.
  const message = err instanceof Error ? err.message : String(err)
  root.appendChild(
    el('div', { class: 'verdict is-alarm', role: 'alert' }, [
      el('span', { class: 'verdict-icon', 'aria-hidden': 'true', text: '[!]' }),
      el('div', { class: 'verdict-body' }, [
        el('span', { class: 'verdict-label', text: 'THIS PAGE FAILED TO START' }),
        el('p', { class: 'verdict-text', text: message }),
      ]),
    ]),
  )
  document.documentElement.dataset.appReady = 'failed'
  throw err
}
