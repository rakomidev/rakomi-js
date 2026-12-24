#!/usr/bin/env node
import { CliError, fetchAttestations, guardPostPublish, OIDC, parseArgs, report } from './lib/cli-common.mjs'
import { assertRekorIssuer, usableRekorEntry } from './lib/sdk-provenance-checks.mjs'

const LABEL = 'rekor-issuer'
guardPostPublish(LABEL, () => {
  const args = parseArgs(process.argv.slice(2))
  if (!args.package || !args['expect-digest']) throw new CliError('missing --package <name> --expect-digest sha512:<hex>')
  const resp = fetchAttestations(args.package, args.version || 'latest', { extract: usableRekorEntry })
  const rekor = usableRekorEntry(resp)
  report(LABEL, assertRekorIssuer(rekor, args['expect-digest'], OIDC.keylessIssuers))
})
