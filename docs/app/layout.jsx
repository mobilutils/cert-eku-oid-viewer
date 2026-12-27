import { Head } from 'nextra/components'
import 'nextra-theme-docs/style.css'
import '../styles/switcher.css'
import '../styles/mermaid.css'

export const metadata = {
    title: {
        default: 'Certificate EKU & OID Viewer — Documentation',
        template: '%s | Certificate EKU & OID Viewer',
    },
}

export default function RootLayout({ children }) {
    return (
        <html lang="en" dir="ltr" suppressHydrationWarning>
            <Head />
            <body>{children}</body>
        </html>
    )
}
