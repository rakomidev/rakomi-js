
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { ProvenanceCheckError, SLSA_PROVENANCE_V1 } from './sdk-provenance-checks.mjs'

export const PUBLIC_REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..')

export class CliError extends Error {}

export function loadIdentity() {
  return JSON.parse(readFileSync(join(PUBLIC_REPO_ROOT, 'sdk-repo-identity.json'), 'utf8'))
}

export const OIDC = Object.freeze({
  workflow: 'publish.yml',
  environment: 'release',
  builderId: 'https://github.com/actions/runner/github-hosted',
  keylessIssuers: Object.freeze(['https://token.actions.githubusercontent.com']),
  roleMailboxes: Object.freeze(['release-bot@rakomi.com']),
})

export function sha512OfFile(path) {
  return `sha512:${createHash('sha512').update(readFileSync(path)).digest('hex')}`
}

export function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts })
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(0, ms))
}

export const ATTESTATION_WAIT = Object.freeze({ budgetMs: 20 * 60_000, firstBackoffMs: 5_000, maxBackoffMs: 60_000 })

export class NotServedError extends Error {}

export function fetchAttestations(
  pkg,
  version = 'latest',
  {
    budgetMs = ATTESTATION_WAIT.budgetMs,
    firstBackoffMs = ATTESTATION_WAIT.firstBackoffMs,
    maxBackoffMs = ATTESTATION_WAIT.maxBackoffMs,
    predicateType = SLSA_PROVENANCE_V1,
    extract = () => undefined,
    fetchText,
    resolveUrl,
    sleep = sleepSync,
    now = Date.now,
    log = (m) => console.error(m),
  } = {},
) {
  const getUrl = resolveUrl || (() => run('npm', ['view', `${pkg}@${version}`, 'dist.attestations.url'], { timeout: 60_000 }).trim())
  const httpGet = fetchText || ((url) => run('curl', ['-sSf', '--max-time', '30', url]))
  const deadline = now() + budgetMs
  let backoff = firstBackoffMs
  let attempt = 0
  let lastErr
  let lastWasMalformed
  for (;;) {
    attempt += 1
    lastWasMalformed = false
    let body
    try {
      const url = getUrl()
      if (!url) throw new CliError(`no dist.attestations.url for ${pkg}@${version} yet`)
      body = httpGet(url)
    } catch (e) {
      lastErr = e
    }
    if (body !== undefined) {
      let parsed
      try {
        parsed = JSON.parse(body)
      } catch {
        lastWasMalformed = true
        lastErr = new ProvenanceCheckError('the attestation bundle served is not JSON')
      }
      if (parsed !== undefined) {
        const list = parsed && Array.isArray(parsed.attestations) ? parsed.attestations : []
        const hit = list.find((a) => a && a.predicateType === predicateType)
        if (hit) {
          try {
            extract(parsed)
            return parsed
          } catch (e) {
            lastWasMalformed = true
            lastErr = e
          }
        } else {
          lastErr = list.length === 0
            ? new CliError('attestation bundle resolved but attestations[] is empty (indexing lag?)')
            : new CliError(`attestation bundle has no ${predicateType} statement yet [${list.map((a) => a?.predicateType).join(', ')}]`)
        }
      }
    }
    const remaining = deadline - now()
    if (remaining <= 0) break
    const wait = Math.min(backoff, maxBackoffMs, remaining)
    log(`  … ${pkg}@${version}: no usable attestation bundle yet (attempt ${attempt}: ${errText(lastErr)}); next attempt in ${Math.ceil(wait / 1000)} s`)
    sleep(wait)
    backoff = Math.min(backoff * 2, maxBackoffMs)
  }
  const minutes = Math.round(budgetMs / 60_000)
  if (lastWasMalformed) {
    throw new ProvenanceCheckError(`the attestation bundle served for ${pkg}@${version} was still not usable after ${minutes} min (${attempt} attempts): ${errText(lastErr)}`)
  }
  throw new NotServedError(`the registry served no usable attestation bundle with a ${predicateType} statement for ${pkg}@${version} within ${minutes} min (${attempt} attempts): ${errText(lastErr)}`)
}

function errText(e) {
  return e && e.message ? e.message : String(e)
}

export function report(label, result) {
  if (result.ok) {
    console.error(`  ✓ ${label}: ${result.reason || 'PASS'}`)
    console.error(`${label}: PASS`)
    process.exit(0)
  }
  const msgs = result.violations && result.violations.length ? result.violations : [result.reason || 'FAIL']
  for (const m of msgs) console.error(`  ✗ ${label}: ${m}`)
  console.error(`${label}: FAIL`)
  process.exit(1)
}

export function guard(label, fn) {
  try {
    fn()
  } catch (e) {
    console.error(`${label}: CANNOT-EVALUATE — ${e && e.message ? e.message : e}`)
    process.exit(2)
  }
}

export function guardPostPublish(label, fn) {
  try {
    fn()
  } catch (e) {
    if (e instanceof NotServedError) {
      console.error(`${label}: CANNOT-EVALUATE — ${e.message}`)
      process.exit(2)
    }
    console.error(`  ✗ ${label}: ${e && e.message ? e.message : e}`)
    console.error(`${label}: FAIL`)
    process.exit(1)
  }
}

export function parseArgs(argv) {
  const out = {}
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      const key = argv[i].slice(2)
      const val = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true
      out[key] = val
    }
  }
  return out
}
