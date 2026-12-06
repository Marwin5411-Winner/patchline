package dev.patchline.patchline

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner

/**
 * Verifies the ML-DSA-65 (FIPS 204) half of a hybrid patch signature. The
 * Ed25519 half is verified in Dart; a patch is installed only if both pass.
 */
object MldsaVerifier {
    const val PUBLIC_KEY_SIZE = 1952
    const val SIGNATURE_SIZE = 3309

    /** Returns false for anything that is not a valid signature, including malformed input. */
    @JvmStatic
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE || signature.size != SIGNATURE_SIZE) return false
        return try {
            val signer = MLDSASigner()
            signer.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey))
            signer.update(message, 0, message.size)
            signer.verifySignature(signature)
        } catch (e: Exception) {
            false
        }
    }
}
