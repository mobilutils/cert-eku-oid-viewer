# Certificate EKU & OID Viewer

A strictly offline, ad-free Android utility for inspecting installed X.509 certificates, full certificate chains, Extended Key Usage (EKU) attributes, and Private Enterprise (PEN) ASN.1 OIDs.

No Ads, No Internet needed, No BS (as usual)

- **KeyChain & Trusted CAs:** Inspect App/VPN credentials via the native KeyChain picker (or direct alias fetch) and browse User/MDM vs. System CAs in `AndroidCAStore`.
- **Deep X.509 Decoding:** Full Leaf → Intermediate → Root chain navigation, SKI/AKI linkage checks, RFC 5280 extensions, private OID vendor resolution, search/filter, and PEM/DER hex copy.
- **Enterprise Ready:** Supports Personal, Work Profile (BYOD/COPE), and Fully Managed devices (Android 9 / API 28+) with 1-tap profile switching and MDM Managed Configurations.
- **Private & Offline:** Requests zero Android permissions (no `INTERNET`), stores no history, disables backups, and never accesses private keys.

## Documentation

- [Documentation (EN / FR)](https://mobilutils.github.io/cert-eku-oid-viewer/)
- [Local P12 Test Certificates](https://mobilutils.github.io/cert-eku-oid-viewer/en/local-p12-cert-creation-verification)
- [Privacy Policy](https://mobilutils.github.io/cert-eku-oid-viewer/en/privacy-policy)
- Local docs build & contributor guide: [docs/README.md](docs/README.md)

## Build

```bash
./gradlew assembleDebug
./gradlew testDebugUnitTest
./gradlew connectedDebugAndroidTest
python3 -m unittest discover -s scripts -p "test_*.py" -v
```
