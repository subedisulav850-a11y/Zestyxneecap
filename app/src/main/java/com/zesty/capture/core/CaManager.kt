// Kotlin, Android 8+, on-device CA + per-host leaf certs (BouncyCastle)
package com.zesty.capture.core

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

class CaManager(private val dir: File) {
    lateinit var caCert: X509Certificate; private set
    private lateinit var caKey: PrivateKey
    private lateinit var leafKeys: KeyPair
    private val rnd = SecureRandom()

    private val ctxCache = object : LinkedHashMap<String, SSLContext>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SSLContext>?) = size > 256
    }

    /** Loads the CA from disk or creates it. Blocking (RSA keygen). */
    @Synchronized
    fun init() {
        if (::caCert.isInitialized) return
        dir.mkdirs()
        val certFile = File(dir, "ca.der")
        val keyFile = File(dir, "ca.key")
        if (certFile.exists() && keyFile.exists()) {
            try {
                caCert = CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(certFile.readBytes())) as X509Certificate
                caKey = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
                caCert.checkValidity()
            } catch (_: Exception) {
                certFile.delete(); keyFile.delete()
            }
        }
        if (!certFile.exists()) generateCa(certFile, keyFile)
        leafKeys = rsa(2048)
        writeExports()
    }

    private fun rsa(bits: Int): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply { initialize(bits, rnd) }.generateKeyPair()

    private fun serial() = BigInteger(63, rnd).add(BigInteger.ONE)

    private fun generateCa(certFile: File, keyFile: File) {
        val kp = rsa(2048)
        val name = X500Name("CN=Zesty Capture Proxy CA, O=Zesty, OU=com.zesty.capture")
        val now = System.currentTimeMillis()
        val b = JcaX509v3CertificateBuilder(
            name, serial(), Date(now - DAY), Date(now + 3650L * DAY), name, kp.public
        )
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        b.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
        caCert = JcaX509CertificateConverter().getCertificate(b.build(signer))
        caKey = kp.private
        certFile.writeBytes(caCert.encoded)
        keyFile.writeBytes(caKey.encoded)
        keyFile.setReadable(false, false); keyFile.setReadable(true, true)
    }

    /** OpenSSL subject_hash_old: first 4 bytes (LE) of MD5 over the DER subject. Android cacerts file name = this + ".0". */
    fun subjectHashOld(): String {
        val md = MessageDigest.getInstance("MD5").digest(caCert.subjectX500Principal.encoded)
        val v = (md[0].toLong() and 0xff) or ((md[1].toLong() and 0xff) shl 8) or
            ((md[2].toLong() and 0xff) shl 16) or ((md[3].toLong() and 0xff) shl 24)
        return "%08x".format(v)
    }

    fun sha256Fingerprint(): String =
        MessageDigest.getInstance("SHA-256").digest(caCert.encoded).joinToString(":") { "%02X".format(it) }

    fun pem(): String {
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(caCert.encoded)
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n"
    }

    fun hashedFile() = File(dir, subjectHashOld() + ".0")
    fun crtFile() = File(dir, "zesty-capture-ca.crt")

    private fun writeExports() {
        hashedFile().writeText(pem())
        crtFile().writeBytes(caCert.encoded)
    }

    /** SSLContext presenting a leaf cert for [host], signed by our CA. Cached. */
    fun contextFor(host: String): SSLContext {
        val key = host.lowercase()
        synchronized(ctxCache) { ctxCache[key]?.let { return it } }
        val ctx = buildContext(key)
        synchronized(ctxCache) { ctxCache[key] = ctx }
        return ctx
    }

    private fun buildContext(host: String): SSLContext {
        val isIp = host.all { it.isDigit() || it == '.' } || host.contains(':')
        val now = System.currentTimeMillis()
        val subject = X500Name("CN=" + host.replace(",", "").replace("=", "").take(60))
        val b = JcaX509v3CertificateBuilder(
            X500Name.getInstance(caCert.subjectX500Principal.encoded),
            serial(), Date(now - DAY), Date(now + 300L * DAY), subject, leafKeys.public
        )
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        b.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment))
        b.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
        b.addExtension(
            Extension.subjectAlternativeName, false,
            GeneralNames(GeneralName(if (isIp) GeneralName.iPAddress else GeneralName.dNSName, host))
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(caKey)
        val leaf = JcaX509CertificateConverter().getCertificate(b.build(signer))

        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null, null)
        ks.setKeyEntry("leaf", leafKeys.private, CharArray(0), arrayOf(leaf, caCert))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, CharArray(0))
        return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, rnd) }
    }

    companion object { private const val DAY = 86_400_000L }
}
