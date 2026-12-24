#!/usr/bin/env node
import { CliError, fetchAttestations, guardPostPublish, loadIdentity, OIDC, parseArgs, report } from './lib/cli-common.mjs'
import { scrubPredicate, usableSlsaStatement } from './lib/sdk-provenance-checks.mjs'
import { loadDenylist, scanText } from './lib/sdk-public-denylist.mjs'

const LABEL = 'provenance-predicate'
guardPostPublish(LABEL, () => {
  const { package: pkg, version } = parseArgs(process.argv.slice(2))
  if (!pkg) throw new CliError('missing --package <name>')
  const resp = fetchAttestations(pkg, version || 'latest', { extract: usableSlsaStatement })
  const statement = usableSlsaStatement(resp)
  const predicate = statement && statement.predicate ? statement.predicate : statement
  const compiled = loadDenylist()
  const denylistMatch = (text) => {
    const hits = scanText(compiled, text)
    return hits && hits.length ? `${hits[0].category}:${hits[0].match}` : null
  }
  report(LABEL, scrubPredicate(predicate, {
    denylistMatch,
    expectedBuilderId: OIDC.builderId,
    expectedRepositorySlug: loadIdentity().slug,
  }))
})
