package dev.patchline.patchline

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Checks the fixture written by the Go signer (see internal/signing/vector_test.go),
 * so a signature made by the CLI is known to verify with the library the app ships.
 */
class MldsaVerifierTest {
    private val fixture = checkNotNull(javaClass.getResource("/hybrid_vector.json")).readText()

    private fun field(name: String): String =
        checkNotNull(Regex("\"$name\": \"([^\"]*)\"").find(fixture)) { "fixture has no $name" }.groupValues[1]

    private val publicKey = Base64.getDecoder().decode(field("public_key").split(":")[2])
    // The fixture is JSON, so the payload's newlines are stored as the two characters `\n`.
    private val message = field("payload").replace("\\n", "\n").toByteArray()
    private val signature = Base64.getDecoder().decode(field("mldsa65"))

    @Test
    fun signatureFromGoSignerVerifies() {
        assertTrue(MldsaVerifier.verify(publicKey, message, signature))
    }

    @Test
    fun changedMessageIsRejected() {
        assertFalse(MldsaVerifier.verify(publicKey, message + 0x0a, signature))
    }

    @Test
    fun changedSignatureIsRejected() {
        val bad = signature.clone().also { it[100] = (it[100].toInt() xor 1).toByte() }
        assertFalse(MldsaVerifier.verify(publicKey, message, bad))
    }

    @Test
    fun malformedInputIsRejectedNotThrown() {
        assertFalse(MldsaVerifier.verify(ByteArray(10), message, signature))
        assertFalse(MldsaVerifier.verify(publicKey, message, ByteArray(10)))
        assertFalse(MldsaVerifier.verify(ByteArray(MldsaVerifier.PUBLIC_KEY_SIZE), message, signature))
    }
}
