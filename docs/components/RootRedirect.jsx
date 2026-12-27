'use client'

import { useRouter } from 'next/navigation'
import { useEffect } from 'react'

export default function RootRedirect() {
    const router = useRouter()

    useEffect(() => {
        const langs =
            typeof navigator !== 'undefined'
                ? navigator.languages?.length
                    ? navigator.languages
                    : [navigator.language || 'en']
                : ['en']
        const prefersFrench = langs.some((l) => l.toLowerCase().startsWith('fr'))
        router.replace(prefersFrench ? '/fr/' : '/en/')
    }, [router])

    return null
}
