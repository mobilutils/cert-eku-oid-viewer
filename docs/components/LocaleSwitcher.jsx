'use client'

import { usePathname } from 'next/navigation'
import { routes } from '../locales'

// docs/components/LocaleSwitcher.jsx
//
// Switches between /en and /fr while staying on the same page.
//  - hrefs always include the basePath (GitHub Pages serves under /cert-eku-oid-viewer)
//  - if the page has no twin in the other locale (see locales.js, generated), the
//    button is rendered disabled with a tooltip instead of linking to a 404.
const LOCALES = [
    { code: 'en', label: 'EN', name: 'English' },
    { code: 'fr', label: 'FR', name: 'Français' },
]

const LABELS = {
    en: { nav: 'Language', unavailable: 'Not available in this language' },
    fr: { nav: 'Langue', unavailable: 'Non disponible dans cette langue' },
}

export default function LocaleSwitcher() {
    const pathname = usePathname() || '/'

    // usePathname never contains the basePath; prepend BASE_PATH explicitly for static export links.
    const base = process.env.BASE_PATH || ''
    const norm =
        pathname.split(/[?#]/)[0].replace(/\.html$/, '').replace(/\/$/, '') || '/'
    const current = norm === '/fr' || norm.startsWith('/fr/') ? 'fr' : 'en'
    const page = norm.replace(/^\/(en|fr)(?=\/|$)/, '') || '/'
    const { nav, unavailable } = LABELS[current]

    const href = (code) => `${base}/${code}${page === '/' ? '/' : `${page}/`}`
    const exists = (code) =>
        code === current || (routes[code] && routes[code].includes(page))

    return (
        <nav className="locale-switcher" aria-label={nav}>
            {LOCALES.map(({ code, label, name }) =>
                exists(code) ? (
                    <a
                        key={code}
                        href={href(code)}
                        hrefLang={code}
                        aria-current={code === current ? 'true' : undefined}
                        aria-label={name}
                        title={name}
                        className={`locale-switcher-btn${code === current ? ' is-active' : ''}`}
                    >
                        {label}
                    </a>
                ) : (
                    <span
                        key={code}
                        role="link"
                        aria-disabled="true"
                        aria-label={`${name} — ${unavailable}`}
                        title={unavailable}
                        className="locale-switcher-btn is-disabled"
                    >
                        {label}
                    </span>
                ),
            )}
        </nav>
    )
}
