#!/usr/bin/env node
import { CliError, fetchAttestations, guardPostPublish, parseArgs, report } from './lib/cli-common.mjs'
import { assertSubjectDigest, usableSlsaStatement } from './lib/sdk-provenance-checks.mjs'

const LABEL = 'provenance-subject'
guardPostPublish(LABEL, () => {
  const args = parseArgs(process.argv.slice(2))
  if (!args.package || !args['expect-digest']) throw new CliError('missing --package <name> --expect-digest sha512:<hex>')
  const resp = fetchAttestations(args.package, args.version || 'latest', { extract: usableSlsaStatement })
  const statement = usableSlsaStatement(resp)
  report(LABEL, assertSubjectDigest(statement, args['expect-digest']))
})
