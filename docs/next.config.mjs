import path from 'node:path'
import { fileURLToPath } from 'node:url'
import nextra from 'nextra'

const dirname = path.dirname(fileURLToPath(import.meta.url))

const withNextra = nextra({
    defaultShowCopyCode: true,
})

// basePath matches the GitHub repo name when served from GitHub Pages
// (https://mobilutils.github.io/cert-eku-oid-viewer -> '/cert-eku-oid-viewer').
// Leave BASE_PATH unset for local dev or a custom domain.
const BASE_PATH = process.env.BASE_PATH || ''

export default withNextra({
    output: 'export',
    trailingSlash: true,
    images: { unoptimized: true },
    basePath: BASE_PATH,
    // Expose BASE_PATH to client-side code (components/Img.jsx, LocaleSwitcher.jsx, RootRedirect.jsx).
    // Without this block `process.env.BASE_PATH` is undefined in the browser bundle.
    env: { BASE_PATH },
    turbopack: {
        root: dirname,
        resolveAlias: {
            'next-mdx-import-source-file': './mdx-components.jsx',
            // Swap Nextra's default Mermaid renderer with our expandable dialog viewer
            '@theguild/remark-mermaid/mermaid': './components/Mermaid.jsx',
        },
    },
    webpack(config) {
        config.resolve.alias['@theguild/remark-mermaid/mermaid'] = path.resolve(
            dirname,
            'components/Mermaid.jsx',
        )
        return config
    },
})
