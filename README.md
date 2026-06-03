# Certificate viewer showing extended attr

A Proof-of-Concept Android application that parses and displays X.509 certificate details from the device's Android KeyStore (KeyChain). The app uses the native KeyChain API to let users select a private key alias, then fully parses the associated certificate chain using Bouncy Castle for ASN.1/OID decoding.

**Purpose:** Inspect certificate details including extensions, fingerprints, key usage, and raw formats (PEM/DER hex) — useful for debugging TLS/mTLS certificate configurations on Android.
