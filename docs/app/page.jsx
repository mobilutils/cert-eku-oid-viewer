import RootRedirect from '../components/RootRedirect'

const BASE_PATH = process.env.BASE_PATH || ''

export const metadata = {
    title: 'Certificate EKU & OID Viewer — Documentation',
}

export default function IndexPage() {
    return (
        <>
            <RootRedirect />
            <noscript>
                <meta httpEquiv="refresh" content={`0;url=${BASE_PATH}/en/`} />
            </noscript>
        </>
    )
}
