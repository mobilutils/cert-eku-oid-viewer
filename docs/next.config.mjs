import nextra from 'nextra'

const withNextra = nextra({
    theme: 'nextra-theme-docs',
    themeConfig: './theme.config.jsx',
})

// basePath matches the GitHub repo name when served from GitHub Pages
// (https://mobilutils.github.io/cert-eku-oid-viewer -> '/cert-eku-oid-viewer').
// Leave BASE_PATH unset for local dev or a custom domain.
const BASE_PATH = process.env.BASE_PATH || ''

export default withNextra({
    output: 'export',
    images: { unoptimized: true },
    basePath: BASE_PATH,
    // Expose BASE_PATH to client-side code (components/Img.jsx, LocaleSwitcher.jsx).
    // Without this block `process.env.BASE_PATH` is undefined in the browser bundle.
    env: { BASE_PATH },
})
