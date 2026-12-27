'use client'

import { useState, useEffect } from 'react'
import { usePathname } from 'next/navigation'
import { routes } from '../locales'

// docs/components/LocaleSwitcher.jsx
//
// Switches between /en and /fr while staying on the same page.
//  - hrefs always include the basePath (GitHub Pages serves under /cert-eku-oid-viewer)
//  - if the page has no twin in the other locale (see locales.js, generated), the
//    button is rendered disabled with a tooltip instead of linking to a 404.
const LOCALES = ['en', 'fr']
const UNAVAILABLE = 'Not available in this language'

function buttonStyle(active, disabled) {
    return {
        padding: '4px 12px',
        borderRadius: '4px',
        border: active ? '2px solid #3b82f6' : '1px solid #e5e7eb',
        background: active ? '#eff6ff' : 'transparent',
        color: active ? '#1d4ed8' : 'inherit',
        textDecoration: 'none',
        cursor: disabled ? 'not-allowed' : 'pointer',
        opacity: disabled ? 0.4 : 1,
        fontSize: '14px',
        fontWeight: active ? '600' : '400',
    }
}

export default function LocaleSwitcher() {
    const [mounted, setMounted] = useState(false)
    const pathname = usePathname() || '/'

    useEffect(() => {
        setMounted(true)
    }, [])

    // Render nothing during SSR to avoid hydration mismatch
    if (!mounted) {
        return null
    }

    // usePathname never contains the basePath; prepend BASE_PATH explicitly for static export links.
    const base = process.env.BASE_PATH || ''
    const norm =
        pathname.split(/[?#]/)[0].replace(/\.html$/, '').replace(/\/$/, '') || '/'
    const current = norm === '/fr' || norm.startsWith('/fr/') ? 'fr' : 'en'
    const page = norm.replace(/^\/(en|fr)(?=\/|$)/, '') || '/'

    const href = (l) => `${base}/${l}${page === '/' ? '/' : `${page}/`}`
    const exists = (l) => l === current || (routes[l] && routes[l].includes(page))

    return (
        <div style={{ display: 'flex', gap: '12px', alignItems: 'center', justifyContent: 'center' }}>
            {LOCALES.map((l) =>
                exists(l) ? (
                    <a
                        key={l}
                        href={href(l)}
                        hrefLang={l}
                        aria-current={l === current ? 'true' : undefined}
                        style={buttonStyle(l === current, false)}
                    >
                        {l.toUpperCase()}
                    </a>
                ) : (
                    <span
                        key={l}
                        role="link"
                        aria-disabled="true"
                        title={UNAVAILABLE}
                        style={buttonStyle(false, true)}
                    >
                        {l.toUpperCase()}
                    </span>
                ),
            )}
        </div>
    )
}
