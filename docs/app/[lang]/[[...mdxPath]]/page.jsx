import { importPage } from 'nextra/pages'
import { useMDXComponents as getMDXComponents } from '../../../mdx-components'
import { routes } from '../../../locales'

export function generateStaticParams() {
    const params = []
    for (const [lang, localeRoutes] of Object.entries(routes)) {
        for (const route of localeRoutes) {
            const mdxPath = route === '/' ? [] : route.replace(/^\//, '').split('/')
            params.push({ lang, mdxPath })
        }
    }
    return params
}

export async function generateMetadata(props) {
    const params = await props.params
    const { metadata } = await importPage([params.lang, ...(params.mdxPath || [])])
    return metadata
}

const Wrapper = getMDXComponents().wrapper

export default async function Page(props) {
    const params = await props.params
    const {
        default: MDXContent,
        toc,
        metadata,
        sourceCode,
    } = await importPage([params.lang, ...(params.mdxPath || [])])

    return (
        <Wrapper toc={toc} metadata={metadata} sourceCode={sourceCode}>
            <MDXContent {...props} params={params} />
        </Wrapper>
    )
}
