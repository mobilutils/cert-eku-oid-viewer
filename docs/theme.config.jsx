// docs/theme.config.jsx
export default {
    logo: <span>Certificate EKU &amp; OID Viewer</span>,
    project: { link: 'https://github.com/mobilutils/cert-eku-oid-viewer' },
    docsRepositoryBase: 'https://github.com/mobilutils/cert-eku-oid-viewer/tree/main/docs',
    logoLink: true,
    useNextSeoProps() {
        return {
            titleTemplate: '%s | Certificate EKU & OID Viewer',
        }
    },
    footer: {
        text: 'Certificate EKU & OID Viewer — mobilutils',
    },
}
