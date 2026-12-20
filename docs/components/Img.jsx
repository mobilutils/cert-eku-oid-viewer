/**
 * Portable <img> that prepends BASE_PATH to image sources.
 *
 * Ensures image URLs resolve properly in static-exported sites (`output: 'export'`)
 * served under a subpath such as GitHub Pages (`/cert-eku-oid-viewer`).
 */
const BASE_PATH = process.env.BASE_PATH || ''

export default function Img({ src, alt, style, ...props }) {
    return <img src={`${BASE_PATH}${src}`} alt={alt} style={style} {...props} />
}
