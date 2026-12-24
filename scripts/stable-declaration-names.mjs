#!/usr/bin/env node

import { existsSync, readdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'

const HASHED = /^(.+)-[A-Za-z0-9_-]{8}$/
const SPECIFIER = /^((?:import|export)\b[^\n"']*?\bfrom\s*|import\s*)(["'])(\.{1,2}\/[^"']+)\2/gm
const FORMATS = [['.d.ts', '.js'], ['.d.cts', '.cjs']]

function fail(message) {
  console.error(`stable-declaration-names: ${message}`)
  process.exit(1)
}

function walk(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    return e.isDirectory() ? walk(path) : [path]
  })
}

const [distArg] = process.argv.slice(2)
if (!distArg) {
  console.error('usage: stable-declaration-names.mjs <dist dir>')
  process.exit(2)
}
const dist = resolve(distArg)
if (!existsSync(dist)) fail(`no such directory: ${distArg}`)
const all = walk(dist).sort()

for (const [dtsExt, jsExt] of FORMATS) {
  const stems = all.filter((f) => f.endsWith(dtsExt)).map((f) => f.slice(0, -dtsExt.length))
  if (stems.length === 0) fail(`no ${dtsExt} file in ${distArg}`)
  const isEntry = (stem) => existsSync(stem + jsExt)
  const known = new Set(stems)
  const text = new Map(stems.map((stem) => [stem, readFileSync(stem + dtsExt, 'utf8')]))
  const target = (stem, specifier) => {
    const path = resolve(dirname(stem), specifier)
    const to = path.endsWith(jsExt) ? path.slice(0, -jsExt.length) : null
    if (to === null || !known.has(to)) fail(`${stem + dtsExt} imports "${specifier}", which is not a declaration file of this build`)
    return to
  }

  const renamed = new Map()
  const taken = new Set(stems)
  const queue = stems.filter(isEntry)
  const seen = new Set(queue)
  for (const stem of queue) {
    for (const [, , , specifier] of text.get(stem).matchAll(SPECIFIER)) {
      const to = target(stem, specifier)
      if (seen.has(to)) continue
      seen.add(to)
      queue.push(to)
      const hashed = HASHED.exec(basename(to))
      if (!hashed) continue
      const base = join(dirname(to), `${hashed[1]}-common`)
      let name = base
      for (let n = 2; taken.has(name); n++) name = `${base}${n}`
      taken.add(name)
      renamed.set(to, name)
    }
  }
  const unreachable = stems.filter((stem) => !seen.has(stem))
  if (unreachable.length > 0) fail(`no entry imports ${unreachable.map((s) => s + dtsExt).join(', ')}`)

  for (const stem of stems) {
    const before = text.get(stem)
    const after = before.replace(SPECIFIER, (match, lead, quote, specifier) => {
      const to = renamed.get(target(stem, specifier))
      if (!to) return match
      return `${lead}${quote}${specifier.slice(0, specifier.lastIndexOf('/') + 1)}${basename(to)}${jsExt}${quote}`
    })
    const left = [...renamed.keys()].find((from) => after.includes(basename(from)))
    if (left) fail(`${stem + dtsExt} still names ${basename(left)} after the rename`)
    if (after !== before) writeFileSync(stem + dtsExt, after)
  }
  for (const [from, to] of renamed) renameSync(from + dtsExt, to + dtsExt)
}
