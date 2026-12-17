package org.centrium.frontier

import java.security.SecureRandom
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.SLHDSAParameters
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner

/** v3.1.1. Only the mobile profile with an empty guardian list is constructed here. */
internal class Policy private constructor(
    private val ed: ByteArray,
    private val ml: ByteArray,
    private val recovery: ByteArray
) {
    init { require(ed.size == 32 && ml.size == 1952 && recovery.size == 48) }
    val hash = (u8(1) + ed + ml).sha512().copyOf(32)
    val account = ("CRX-ACC".ascii() + encode()).sha256()

    // Commonware usize for 1952 is the two-byte unsigned varint a0 0f.
    fun encode() = u8(1) + ed + byteArrayOf(0xa0.toByte(), 0x0f) + ml + recovery + byteArrayOf(0, 0)

    fun prehash(chain: Long, payload: ByteArray) =
        ("CENTRIUM-V3.1.1\u0000".ascii() + u8(1) + le64(chain) + u8(1) + hash +
            le32(payload.size) + payload).sha512()

    fun popHash(chain: Long) = prehash(chain, "CRX-POP".ascii() + encode())

    fun unsigned(chain: Long, nonce: Long, fee: Long, op: ByteArray): ByteArray {
        require(op.size in 4..541 && nonce >= 0 && fee >= 0)
        return be64(chain) + account + be64(nonce) + be64(fee) + u8(0x20) + be16(op.size) + op
    }

    fun verify(prehash: ByteArray, sig: ByteArray) {
        verifyHybrid(ed, ml, prehash, sig)
    }

    companion object {
        fun decode(raw: ByteArray): Policy {
            require(raw.size == 2037)
            val policy = Policy(raw.copyOfRange(1, 33), raw.copyOfRange(35, 1987), raw.copyOfRange(1987, 2035))
            require(policy.encode().contentEquals(raw)) { "Invalid mobile account" }
            return policy
        }

        /** Each callback must seal the plaintext synchronously before it is erased. */
        fun generate(storeHot: (ByteArray) -> Unit, storeRecovery: (ByteArray) -> Unit): Policy {
            val random = SecureRandom()
            val generator = SLHDSAKeyPairGenerator()
            generator.init(SLHDSAKeyGenerationParameters(random, SLHDSAParameters.sha2_192s))
            val pair = generator.generateKeyPair()
            val slh = pair.private as SLHDSAPrivateKeyParameters
            val recovery = (pair.public as SLHDSAPublicKeyParameters).encoded
            val raw = slh.encoded
            try {
                check(raw.size == 96)
                storeRecovery(raw)
            } finally {
                raw.fill(0)
                slh.destroy()
            }
            val seeds = randomBytes(64)
            try {
                val ed = Ed25519PrivateKeyParameters(seeds, 0).generatePublicKey().encoded
                return withMl(seeds) { key ->
                    val policy = Policy(ed, key.publicKey, recovery)
                    storeHot(seeds)
                    policy
                }
            } finally {
                seeds.fill(0)
            }
        }
    }
}

internal fun verifyHybrid(ed: ByteArray, ml: ByteArray, prehash: ByteArray, sig: ByteArray) {
    require(ed.size == 32 && ml.size == 1952)
    require(prehash.size == 64 && sig.size == 3373)
    val edSig = sig.copyOf(64)
    val first = Ed25519Signer()
    first.init(false, Ed25519PublicKeyParameters(ed, 0))
    first.update(prehash, 0, prehash.size)
    check(first.verifySignature(edSig)) { "Ed25519 signature failed" }
    val chained = chainedDigest(prehash, edSig)
    val second = MLDSASigner()
    second.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, ml))
    second.update(chained, 0, chained.size)
    check(second.verifySignature(sig.copyOfRange(64, sig.size))) { "ML-DSA-65 signature failed" }
}

private fun chainedDigest(prehash: ByteArray, edSig: ByteArray) =
    ("CENTRIUM-CHAIN-PQ".ascii() + prehash + edSig).sha512()

private fun <T> withMl(seeds: ByteArray, f: (MLDSAPrivateKeyParameters) -> T): T {
    val seed = seeds.copyOfRange(32, 64)
    try {
        val key = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)
        try {
            return f(key)
        } finally {
            key.destroy()
        }
    } finally {
        seed.fill(0)
    }
}

/** Plaintext hot material lives for one verified signature. It never includes the recovery key. */
internal class Hybrid(private val policy: Policy, private val unseal: () -> ByteArray) {
    private fun sign(prehash: ByteArray): ByteArray {
        val secrets = unseal()
        try {
            check(secrets.size == 64)
            val first = Ed25519Signer()
            first.init(true, Ed25519PrivateKeyParameters(secrets, 0))
            first.update(prehash, 0, prehash.size)
            val ed = first.generateSignature()
            val digest = chainedDigest(prehash, ed)
            val pq = withMl(secrets) { key ->
                val second = MLDSASigner()
                second.init(true, ParametersWithRandom(key, SecureRandom()))
                second.update(digest, 0, digest.size)
                second.generateSignature()
            }
            return (ed + pq).also { policy.verify(prehash, it) }
        } finally {
            secrets.fill(0)
        }
    }

    fun registration(chain: Long) = u8(1) + policy.encode() + sign(policy.popHash(chain))

    fun transaction(chain: Long, nonce: Long, fee: Long, op: ByteArray): ByteArray {
        val tx = policy.unsigned(chain, nonce, fee, op)
        return tx + u8(1) + sign(policy.prehash(chain, tx))
    }

    private fun signCore(chain: Long, nonce: Long, fee: Long, body: ByteArray): ByteArray {
        require(chain >= 0 && nonce >= 0 && fee > 0)
        val tx = be64(chain) + policy.account + be64(nonce) + be64(fee) + body
        return tx + u8(1) + sign(policy.prehash(chain, tx))
    }

    fun transfer(chain: Long, nonce: Long, fee: Long, to: ByteArray, amount: Long): ByteArray {
        require(to.size == 32 && !to.contentEquals(policy.account) && amount > 0)
        return signCore(chain, nonce, fee, u8(2) + to + be64(amount))
    }

    fun cancelPending(chain: Long, nonce: Long, fee: Long, id: ByteArray): ByteArray {
        require(id.size == 32)
        return signCore(chain, nonce, fee, u8(3) + id)
    }
}
