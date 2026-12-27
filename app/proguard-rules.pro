# Project-specific R8/ProGuard rules.
# CertParser and its parser decoders (StandardExtensionDecoders, GeneralNameDecoder,
# Asn1Formatter) use public Bouncy Castle ASN.1 APIs (no reflection), so R8 can
# safely tree-shake unused Bouncy Castle classes and crypto engines.

# Bouncy Castle LDAP/CRL lookup references javax.naming which is absent on Android
-dontwarn javax.naming.**
