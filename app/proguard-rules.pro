# Add project specific ProGuard rules here.
# By default, the flags in this file are appended to flags specified
# in /Users/enola/Android/Sdk/tools/proguard/proguard-android-optimize.txt

# Keep Bouncy Castle classes
-keep class org.bouncycastle.** { *; }

# Bouncy Castle LDAP/CRL lookup uses javax.naming which is not on Android
-dontwarn javax.naming.NamingEnumeration
-dontwarn javax.naming.NamingException
-dontwarn javax.naming.directory.Attribute
-dontwarn javax.naming.directory.Attributes
-dontwarn javax.naming.directory.DirContext
-dontwarn javax.naming.directory.InitialDirContext
-dontwarn javax.naming.directory.SearchControls
-dontwarn javax.naming.directory.SearchResult
