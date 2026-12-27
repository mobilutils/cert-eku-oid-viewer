import { Footer, Layout, Navbar } from 'nextra-theme-docs'
import { getPageMap } from 'nextra/page-map'
import LocaleSwitcher from '../../components/LocaleSwitcher'

export const dynamicParams = false

export function generateStaticParams() {
    return [{ lang: 'en' }, { lang: 'fr' }]
}

export default async function LocaleLayout({ children, params }) {
    const { lang } = await params
    const pageMap = await getPageMap(`/${lang}`)

    const navbar = (
        <Navbar
            logo={<span>Certificate EKU &amp; OID Viewer</span>}
            logoLink={`/${lang}/`}
            projectLink="https://github.com/mobilutils/cert-eku-oid-viewer"
        />
    )

    const footer = <Footer>Certificate EKU &amp; OID Viewer — mobilutils</Footer>

    return (
        <Layout
            navbar={navbar}
            footer={footer}
            pageMap={pageMap}
            docsRepositoryBase="https://github.com/mobilutils/cert-eku-oid-viewer/tree/main/docs"
        >
            {children}
            <div className="locale-switcher-container">
                <LocaleSwitcher />
            </div>
        </Layout>
    )
}
