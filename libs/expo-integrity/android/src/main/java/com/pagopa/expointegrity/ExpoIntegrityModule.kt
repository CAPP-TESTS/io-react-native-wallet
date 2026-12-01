package com.pagopa.expointegrity

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import androidx.annotation.RequiresApi
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec
import java.util.UUID

class ExpoIntegrityModule : Module() {
  private var tokenProvider: StandardIntegrityManager.StandardIntegrityTokenProvider? = null

  override fun definition() = ModuleDefinition {
    Name("ExpoIntegrity")

    AsyncFunction("isPlayServicesAvailable") { promise: Promise ->
      val context = appContext.reactContext
      if (context == null) {
        promise.reject("UNSUPPORTED_DEVICE", "React context is unavailable", null)
      } else {
        promise.resolve(isPlayServicesAvailable(context))
      }
    }

    /**
     * Resolves with the hardware attestation capabilities of the device:
     * - sdkInt: the SDK version of the running OS;
     * - firstApiLevel: the SDK version the device has been launched with, see [getFirstApiLevel];
     * - isHardwareAttestationSupported: true if the device has been launched with Android 8.0 (API 26)
     *   or later, when hardware attestation became a mandatory feature;
     * - hasStrongBox: true if the device has a StrongBox Keymaster;
     * - hasAttestKey: true if the device supports app attest keys (API 31+);
     * - isPlayServicesAvailable: same result of isPlayServicesAvailable.
     * This is not a security check: it is meant to choose which integrity proofs to produce.
     */
    AsyncFunction("getHardwareAttestationCapabilities") { promise: Promise ->
      val context = appContext.reactContext
      if (context == null) {
        promise.reject("UNSUPPORTED_DEVICE", "React context is unavailable", null)
      } else {
        val firstApiLevel = getFirstApiLevel()
        promise.resolve(
          mapOf(
            "sdkInt" to Build.VERSION.SDK_INT,
            "firstApiLevel" to firstApiLevel,
            "isHardwareAttestationSupported" to isHardwareAttestationSupported(firstApiLevel),
            "hasStrongBox" to hasStrongBox(context),
            "hasAttestKey" to hasAttestKey(context),
            "isPlayServicesAvailable" to isPlayServicesAvailable(context)
          )
        )
      }
    }

    AsyncFunction("prepareIntegrityToken") { projectNumber: String, promise: Promise ->
      val number = projectNumber.toLongOrNull()
      val context = appContext.reactContext
      when {
        number == null -> promise.reject("WRONG_GOOGLE_CLOUD_PROJECT_NUMBER_FORMAT", "WRONG_GOOGLE_CLOUD_PROJECT_NUMBER_FORMAT", null)
        context == null -> promise.reject("PREPARE_FAILED", "React context is unavailable", null)
        else -> try {
          val manager = IntegrityManagerFactory.createStandard(context)
          val request = StandardIntegrityManager.PrepareIntegrityTokenRequest.builder()
            .setCloudProjectNumber(number).build()
          manager.prepareIntegrityToken(request)
            .addOnSuccessListener { tokenProvider = it; promise.resolve() }
            .addOnFailureListener { promise.reject("PREPARE_FAILED", it.message ?: "PREPARE_FAILED", it) }
        } catch (e: Exception) {
          promise.reject("PREPARE_FAILED", e.message ?: "PREPARE_FAILED", e)
        }
      }
    }

    AsyncFunction("requestIntegrityToken") { requestHash: String?, promise: Promise ->
      val provider = tokenProvider
      if (provider == null) {
        promise.reject("PREPARE_NOT_CALLED", "PREPARE_NOT_CALLED", null)
      } else {
        try {
          val request = StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
            .setRequestHash(requestHash).build()
          provider.request(request)
            .addOnSuccessListener { promise.resolve(it.token()) }
            .addOnFailureListener { promise.reject("REQUEST_TOKEN_FAILED", it.message ?: "REQUEST_TOKEN_FAILED", it) }
        } catch (e: Exception) {
          promise.reject("REQUEST_TOKEN_FAILED", e.message ?: "REQUEST_TOKEN_FAILED", e)
        }
      }
    }

    /**
     * Generates a hardware key with the given alias and resolves with its key attestation chain.
     * When [useAttestKey] is true and the device supports app attest keys (API 31+), the key is attested
     * by a dedicated attest key generated along with it, see [generateKeyWithAttestKey]: the chain starts
     * with the certificate of the key followed by the chain of the attest key. If the attest key generation
     * fails, the key is generated without attest key.
     */
    AsyncFunction("getAttestation") { challenge: String, keyAlias: String, useAttestKey: Boolean, promise: Promise ->
      val context = appContext.reactContext
      if (context == null) {
        promise.reject("REQUEST_ATTESTATION_FAILED", "React context is unavailable", null)
      } else {
        Thread {
          try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
              promise.reject("UNSUPPORTED_DEVICE", "UNSUPPORTED_DEVICE", null)
              return@Thread
            }
            val keyStore = loadKeyStore()
            if (keyStore.containsAlias(keyAlias)) {
              promise.reject("KEY_ALREADY_EXISTS", "KEY_ALREADY_EXISTS", null)
              return@Thread
            }
            val challengeBytes = challenge.toByteArray()
            val strongBox = hasStrongBox(context)
            val attestation = if (
              useAttestKey &&
              Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
              hasAttestKey(context)
            ) {
              val attestKeyAlias = attestKeyAliasFor(keyAlias)
              try {
                generateKeyWithAttestKey(keyStore, keyAlias, challengeBytes, strongBox)
                encodeAttestation(keyStore, keyAlias, attestKeyAlias)
              } catch (e: Exception) {
                // Some devices declare the app attest key feature without a working implementation: the key
                // is generated without attest key, then the backend can't pin the device
                Log.w(TAG, "Attest key generation failed, generating the key without attest key", e)
                deleteKeyQuietly(keyStore, keyAlias)
                deleteKeyQuietly(keyStore, attestKeyAlias)
                generateEncodedAttestation(keyStore, keyAlias, challengeBytes, strongBox)
              }
            } else {
              generateEncodedAttestation(keyStore, keyAlias, challengeBytes, strongBox)
            }
            promise.resolve(attestation)
          } catch (e: ModuleError) {
            promise.reject(e.code, e.code, e.cause)
          } catch (e: Exception) {
            promise.reject("REQUEST_ATTESTATION_FAILED", e.message ?: "REQUEST_ATTESTATION_FAILED", e)
          }
        }.start()
      }
    }

    /**
     * Generates a fresh key attestation to be sent along with each integrity assertion, alongside the
     * Play Integrity token when available. A temporary key pair is generated with the given challenge,
     * its chain is returned with the same format of getAttestation and the key pair is deleted.
     * When [keyAlias] has been generated by getAttestation with an attest key, the temporary key pair is
     * attested by the same attest key, so that the backend can verify that the attestation comes from the
     * registered device by checking the pinned attest key public key.
     */
    AsyncFunction("getAttestationAssertion") { challenge: String, keyAlias: String?, promise: Promise ->
      val context = appContext.reactContext
      if (context == null) {
        promise.reject("ATTESTATION_ASSERTION_FAILED", "React context is unavailable", null)
      } else {
        Thread {
          if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N ||
            !isHardwareAttestationSupported(getFirstApiLevel())
          ) {
            promise.reject("HARDWARE_ATTESTATION_NOT_SUPPORTED", "HARDWARE_ATTESTATION_NOT_SUPPORTED", null)
            return@Thread
          }
          val assertionKeyAlias = ASSERTION_KEY_ALIAS_PREFIX + UUID.randomUUID().toString()
          var keyStore: KeyStore? = null
          try {
            val loadedKeyStore = loadKeyStore()
            keyStore = loadedKeyStore
            val attestKeyAlias = keyAlias?.let { attestKeyAliasFor(it) }
              ?.takeIf { hasAttestKey(context) && loadedKeyStore.containsAlias(it) }
            promise.resolve(
              generateEncodedAttestation(
                loadedKeyStore,
                assertionKeyAlias,
                challenge.toByteArray(),
                hasStrongBox(context),
                attestKeyAlias
              )
            )
          } catch (e: ModuleError) {
            promise.reject(e.code, e.code, e.cause)
          } catch (e: Exception) {
            promise.reject("ATTESTATION_ASSERTION_FAILED", e.message ?: "ATTESTATION_ASSERTION_FAILED", e)
          } finally {
            keyStore?.let { deleteKeyQuietly(it, assertionKeyAlias) }
          }
        }.start()
      }
    }
  }

  /** Error with an integrity error code, rejected as it is. */
  private class ModuleError(val code: String, cause: Throwable? = null) : Exception(code, cause)

  private fun loadKeyStore(): KeyStore = try {
    KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
  } catch (e: Exception) {
    throw ModuleError("KEYSTORE_NOT_INITIALIZED", e)
  }

  private fun isPlayServicesAvailable(context: Context): Boolean {
    val status = GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(context)
    return status in listOf(
      ConnectionResult.SUCCESS,
      ConnectionResult.SERVICE_UPDATING,
      ConnectionResult.SERVICE_VERSION_UPDATE_REQUIRED
    )
  }

  private fun hasStrongBox(context: Context) =
    Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
      context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

  private fun hasAttestKey(context: Context) =
    Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
      context.packageManager.hasSystemFeature(PackageManager.FEATURE_KEYSTORE_APP_ATTEST_KEY)

  /**
   * Gets the SDK version the device has been launched with, i.e. the `ro.product.first_api_level`
   * system property, read on a best effort basis as done by the GrapheneOS Auditor app, since it is not
   * exposed by the public SDK (Build.VERSION.DEVICE_INITIAL_SDK_INT is a system API). When the property is
   * not set the device has been launched with the running OS version, thus [Build.VERSION.SDK_INT] is
   * returned, which is also the fallback when the property can't be read.
   */
  private fun getFirstApiLevel(): Int {
    val firstApiLevel = readSystemProperty(FIRST_API_LEVEL_PROPERTY)?.toIntOrNull() ?: 0
    return if (firstApiLevel > 0) firstApiLevel else Build.VERSION.SDK_INT
  }

  @SuppressLint("PrivateApi")
  private fun readSystemProperty(name: String): String? = try {
    Class.forName("android.os.SystemProperties").getMethod("get", String::class.java)
      .invoke(null, name) as? String
  } catch (_: Exception) {
    null
  }

  /**
   * Hardware attestation is a mandatory feature for devices launched with Android 8.0 (API 26) or later.
   */
  private fun isHardwareAttestationSupported(firstApiLevel: Int) =
    Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && firstApiLevel > Build.VERSION_CODES.N_MR1

  private fun attestKeyAliasFor(keyAlias: String) = keyAlias + ATTEST_KEY_ALIAS_SUFFIX

  /**
   * Generates a key, see [generateKeyWithFallback], and returns its encoded attestation chain.
   */
  private fun generateEncodedAttestation(
    keyStore: KeyStore,
    alias: String,
    challenge: ByteArray,
    strongBox: Boolean,
    attestKeyAlias: String? = null
  ): String {
    generateKeyWithFallback(alias, challenge, strongBox, keyStore, attestKeyAlias)
    return encodeAttestation(keyStore, alias, attestKeyAlias)
  }

  /**
   * Returns the encoded attestation chain of a hardware backed key: a base64-encoded comma-separated
   * list of base64 certificates.
   */
  private fun encodeAttestation(keyStore: KeyStore, alias: String, attestKeyAlias: String?): String {
    val privateKey = keyStore.getKey(alias, null) as? PrivateKey
      ?: throw Exception("Unable to get the generated key pair")
    if (!isHardwareBacked(privateKey)) {
      throw ModuleError("KEY_IS_NOT_HARDWARE_BACKED")
    }
    val chain = getAttestationChain(keyStore, alias, attestKeyAlias)
      ?: throw Exception("Unable to get the certificate chain")
    val certificates = chain.joinToString(",") {
      Base64.encodeToString(it.encoded, Base64.DEFAULT)
    }
    return Base64.encodeToString(certificates.toByteArray(), Base64.DEFAULT)
  }

  /**
   * Gets the certificate chain of a key. When the key is attested by an attest key, the chain is the
   * certificate of the key followed by the chain of the attest key.
   */
  private fun getAttestationChain(
    keyStore: KeyStore,
    alias: String,
    attestKeyAlias: String?
  ): Array<Certificate>? {
    if (attestKeyAlias == null) {
      return keyStore.getCertificateChain(alias)
    }
    val certificate = keyStore.getCertificate(alias) ?: return null
    val attestKeyChain = keyStore.getCertificateChain(attestKeyAlias) ?: return null
    return arrayOf(certificate) + attestKeyChain
  }

  private fun generateKeyWithFallback(
    alias: String,
    challenge: ByteArray,
    strongBox: Boolean,
    keyStore: KeyStore,
    attestKeyAlias: String? = null
  ): KeyPair {
    if (!strongBox) {
      return generateKey(alias, challenge, false, attestKeyAlias)
    }

    try {
      val keyPair = generateKey(alias, challenge, true, attestKeyAlias)
      if (isCertificateChainValid(getAttestationChain(keyStore, alias, attestKeyAlias))) {
        return keyPair
      }
      Log.w(TAG, "StrongBox key attestation certificate chain is invalid, retrying with TEE")
    } catch (e: Exception) {
      Log.w(TAG, "StrongBox key generation failed, retrying with TEE", e)
    }

    deleteKeyQuietly(keyStore, alias)
    return generateKey(alias, challenge, false, attestKeyAlias)
  }

  /**
   * Generates an attest key and a key attested by it, both with the same security level.
   * The attest key allows the backend to pin its public key when the key is registered and to verify
   * that the fresh attestations generated by getAttestationAssertion come from the same device, as only
   * this attest key, which never leaves the secure hardware, can sign them.
   * With StrongBox, the keys are generated again in the TEE when the StrongBox generation fails or the
   * certificate chain is not valid, as in [generateKeyWithFallback].
   */
  @RequiresApi(Build.VERSION_CODES.S)
  private fun generateKeyWithAttestKey(
    keyStore: KeyStore,
    keyAlias: String,
    challenge: ByteArray,
    strongBox: Boolean
  ) {
    val attestKeyAlias = attestKeyAliasFor(keyAlias)
    val generate = { inStrongBox: Boolean ->
      deleteKeyQuietly(keyStore, attestKeyAlias)
      generateKey(attestKeyAlias, challenge, inStrongBox, purposes = KeyProperties.PURPOSE_ATTEST_KEY)
      generateKey(keyAlias, challenge, inStrongBox, attestKeyAlias)
    }
    val generateOrCleanUp = { inStrongBox: Boolean ->
      try {
        generate(inStrongBox)
      } catch (e: Exception) {
        deleteKeyQuietly(keyStore, keyAlias)
        deleteKeyQuietly(keyStore, attestKeyAlias)
        throw e
      }
    }

    if (!strongBox) {
      generateOrCleanUp(false)
      return
    }

    try {
      generate(true)
      if (isCertificateChainValid(getAttestationChain(keyStore, keyAlias, attestKeyAlias))) {
        return
      }
      Log.w(TAG, "StrongBox key attestation certificate chain is invalid, retrying with TEE")
    } catch (e: Exception) {
      Log.w(TAG, "StrongBox key generation failed, retrying with TEE", e)
    }

    deleteKeyQuietly(keyStore, keyAlias)
    generateOrCleanUp(false)
  }

  private fun isCertificateChainValid(chain: Array<Certificate>?): Boolean {
    if (chain == null || chain.size < 2) {
      return false
    }
    return try {
      for (i in 0 until chain.lastIndex) {
        chain[i].verify(chain[i + 1].publicKey)
      }
      true
    } catch (e: Exception) {
      Log.w(TAG, "Invalid key attestation certificate chain", e)
      false
    }
  }

  private fun deleteKeyQuietly(keyStore: KeyStore, alias: String) {
    try {
      keyStore.deleteEntry(alias)
    } catch (e: Exception) {
      Log.w(TAG, "Unable to delete the key pair $alias", e)
    }
  }

  /**
   * Generates a key pair. When [attestKeyAlias] is set (API 31+), its attestation is signed by that
   * attest key, which must have the same security level, instead of the device attestation key.
   */
  private fun generateKey(
    alias: String,
    challenge: ByteArray,
    strongBox: Boolean,
    attestKeyAlias: String? = null,
    purposes: Int = KeyProperties.PURPOSE_SIGN
  ): KeyPair {
    val builder = KeyGenParameterSpec.Builder(alias, purposes)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
      .setKeySize(256)
      .setAttestationChallenge(challenge)
    if (attestKeyAlias != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      builder.setAttestKeyAlias(attestKeyAlias)
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && strongBox) {
      builder.setIsStrongBoxBacked(true)
    }
    val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER)
    generator.initialize(builder.build())
    return generator.generateKeyPair()
  }

  private fun isHardwareBacked(key: PrivateKey): Boolean {
    val factory = KeyFactory.getInstance(key.algorithm, KEYSTORE_PROVIDER)
    val info = factory.getKeySpec(key, KeyInfo::class.java)
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      info.securityLevel in listOf(
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        KeyProperties.SECURITY_LEVEL_STRONGBOX,
        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE
      )
    } else {
      @Suppress("DEPRECATION")
      info.isInsideSecureHardware
    }
  }

  companion object {
    private const val TAG = "ExpoIntegrity"
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val FIRST_API_LEVEL_PROPERTY = "ro.product.first_api_level"
    private const val ASSERTION_KEY_ALIAS_PREFIX = "io_integrity_assertion_"
    private const val ATTEST_KEY_ALIAS_SUFFIX = "_attest_key"
  }
}
