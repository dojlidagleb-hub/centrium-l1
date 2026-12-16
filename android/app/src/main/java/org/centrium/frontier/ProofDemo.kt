package org.centrium.frontier

/** Read signed, public testnet transcripts. The sample anchor never changes wallet settings. */
internal object ProofDemo {
    const val PIN = "6bb20d46dc3f0d8d1f703cfe5dc6562c6e97dcfee8c3ea6e2c583e366c46b795"
    const val PLAN = "840eda80d5ecfc7fe0903dff357584e8ba7a385a72cd9e713d3755681480e3c1"

    fun verify(bytes: ByteArray) = Witness.verify(bytes, PIN, PLAN, 17)

    /** Flip one bit of the last Merkle sibling. Only the exact expected failure counts. */
    fun detectTamper(original: ByteArray) {
        val changed = original.clone()
        changed[changed.lastIndex] = (changed.last().toInt() xor 1).toByte()
        val result = runCatching { verify(changed) }.exceptionOrNull()
        check(result is IllegalArgumentException && result.message == "State does not match the block") {
            "The sample integrity check did not produce the expected result"
        }
    }
}
