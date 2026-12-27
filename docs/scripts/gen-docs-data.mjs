#!/usr/bin/env node
// docs/scripts/gen-docs-data.mjs
//
// Generates data files derived from the docs tree.
//   node scripts/gen-docs-data.mjs           -> write generated files (default, used by prebuild/predev)
//   node scripts/gen-docs-data.mjs --write   -> same
//   node scripts/gen-docs-data.mjs --check   -> write nothing; exit 1 if locales.js is stale
//                                               or any `_meta.js` key has no matching page/folder
//
// Generates:
//   docs/locales.js — existing routes per locale, used by LocaleSwitcher to disable the
//                     language button when the target page does not exist.
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const DOCS = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PAGES = join(DOCS, 'content')
const LOCALES = ['en', 'fr']
const PAGE_EXT = /\.(mdx|md|jsx|tsx)$/

const checkMode = process.argv.includes('--check')
const errors = []

function walk(dir) {
    const out = []
    for (const name of readdirSync(dir).sort()) {
        const full = join(dir, name)
        if (statSync(full).isDirectory()) out.push(...walk(full))
        else out.push(full)
    }
    return out
}

/** Route of a page file relative to its locale root, e.g. `/privacy-policy`. */
function routeOf(file, localeDir) {
    let rel = relative(localeDir, file).split('\\').join('/').replace(PAGE_EXT, '')
    if (rel === 'index') return '/'
    if (rel.endsWith('/index')) rel = rel.slice(0, -'/index'.length)
    return '/' + rel
}

function loadMeta(file) {
    const src = readFileSync(file, 'utf8')
    const mod = { exports: {} }
    // eslint-disable-next-line no-new-func
    new Function('module', src.replace(/export\s+default/, 'module.exports ='))(mod)
    return mod.exports
}

// ── 1. dead `_meta.js` keys ───────────────────────────────────────────────

function checkMetaKeys() {
    for (const file of walk(PAGES).filter((f) => f.endsWith('/_meta.js'))) {
        const dir = dirname(file)
        const meta = loadMeta(file)
        for (const [key, value] of Object.entries(meta)) {
            if (key === '*') continue
            if (value && typeof value === 'object' && (value.type === 'separator' || value.href)) continue
            const hasPage = ['.mdx', '.md', '.jsx', '.tsx'].some((ext) => existsSync(join(dir, key + ext)))
            const hasFolder = existsSync(join(dir, key)) && statSync(join(dir, key)).isDirectory()
            if (!hasPage && !hasFolder) {
                errors.push(`dead _meta key "${key}" in ${relative(DOCS, file)} (no matching page or folder)`)
            }
        }
    }
}

// ── 2. docs/locales.js ────────────────────────────────────────────────────

function renderLocales() {
    const lines = [
        '// GENERATED FILE — do not edit. Run `npm run gen` (or any build) to regenerate.',
        '// Source: scripts/gen-docs-data.mjs — lists the routes that exist in each locale.',
        '',
        "export const locales = ['en', 'fr']",
        '',
        '/** Routes relative to the locale root ("/" = locale home). */',
        'export const routes = {',
    ]

    for (const locale of LOCALES) {
        const localeDir = join(PAGES, locale)
        const pageFiles = existsSync(localeDir)
            ? walk(localeDir).filter((f) => PAGE_EXT.test(f) && !f.endsWith('/_meta.js'))
            : []
        const routes = [...new Set(pageFiles.map((f) => routeOf(f, localeDir)))].sort()
        lines.push(`    ${locale}: [`)
        for (const r of routes) {
            lines.push(`        '${r}',`)
        }
        lines.push('    ],')
    }

    lines.push('}')
    lines.push('')
    return lines.join('\n')
}

checkMetaKeys()

const localesPath = join(DOCS, 'locales.js')
const rendered = renderLocales()

if (checkMode) {
    if (!existsSync(localesPath)) {
        errors.push('docs/locales.js is missing — run `npm run gen`')
    } else if (readFileSync(localesPath, 'utf8') !== rendered) {
        errors.push('docs/locales.js is out of date — run `npm run gen`')
    }
    if (errors.length > 0) {
        for (const err of errors) console.error(`ERROR: ${err}`)
        process.exit(1)
    }
    console.log('docs check passed: _meta.js keys and locales.js are valid.')
} else {
    if (errors.length > 0) {
        for (const err of errors) console.error(`ERROR: ${err}`)
        process.exit(1)
    }
    writeFileSync(localesPath, rendered, 'utf8')
    console.log('Generated docs/locales.js')
}
