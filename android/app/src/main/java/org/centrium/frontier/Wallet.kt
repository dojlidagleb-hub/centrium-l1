package org.centrium.frontier

import org.json.JSONObject

internal class Identity private constructor(
    val policy: Policy,
    val chain: Long,
    val fee: Long,
    val endpoint: String,
    val registration: ByteArray,
    val attested: String?,
    val created: Long,
    val hot: Hybrid
) {
    companion object {
        @Synchronized
        fun create(
            disk: Journal, device: Device, tip: Tip, endpoint: String, attested: String?, log: Trace
        ): Identity {
            require(disk.read("identity") == null && disk.ids().isEmpty()) { "Кошелёк уже существует" }
            require(tip.fee in 1..UNIT && tip.chain >= 0)
            var sealedHot = byteArrayOf()
            var sealedRecovery = byteArrayOf()
            val policy = timed(log, "KEY", "Создание Ed25519, ML-DSA-65 и SLH-DSA-SHA2-192s") {
                Policy.generate({ sealedHot = disk.seal("hot", it) }, { sealedRecovery = disk.seal("slh", it) })
            }
            val registration = timed(log, "SIGN", "Доказательство владения аккаунтом") {
                Hybrid(policy) { disk.unseal("hot", sealedHot) }.registration(tip.chain)
            }
            disk.update("identity") { json ->
                require(json.length() == 0)
                json.put("public", policy.encode().hex()).put("hot", sealedHot.hex()).put("slh", sealedRecovery.hex())
                    .put("point", device.point.hex()).put("registration", registration.hex())
                    .put("endpoint", endpoint).put("chain", tip.chain).put("fee", tip.fee)
                    .put("created", System.currentTimeMillis())
                if (attested != null) json.put("attested", attested)
            }
            return load(disk, device)
        }

        fun load(disk: Journal, device: Device): Identity {
            val root = requireNotNull(disk.read("identity")) { "Нет кошелька" }
            require(root.bin("point").contentEquals(device.point)) { "Ключ устройства изменился" }
            val policy = Policy.decode(root.bin("public"))
            val chain = root.getLong("chain")
            val registration = root.bin("registration")
            require(registration.size == 5411 && registration.copyOf(2038).contentEquals(u8(1) + policy.encode()))
            policy.verify(policy.popHash(chain), registration.copyOfRange(2038, registration.size))
            val hot = root.bin("hot")
            return Identity(
                policy, chain, root.getLong("fee"), root.getString("endpoint"), registration,
                root.optString("attested").ifBlank { null }, root.getLong("created"),
                Hybrid(policy) { disk.unseal("hot", hot) }
            )
        }
    }
}

internal data class WalletView(
    val endpoint: String, val funds: Funds?, val height: Long, val selected: String,
    val ids: List<String>, val snapshot: Snapshot?, val received: Boolean,
    val sentTo: Int?, val receipt: Boolean, val pending: String?, val lastSeen: Long?, val pin: String?
)

/** Shared by the UI and WorkManager. A single persistent outbox serializes account nonces. */
internal class Wallet(
    val identity: Identity,
    private val disk: Journal,
    private val device: Device,
    private val log: Trace,
    private val wake: () -> Unit
) {
    companion object { private val network = Any() }
    private val chain = identity.chain
    private val policy = identity.policy
    val slots = Slots(disk, device, policy.account, chain, log)

    private fun settings() = disk.read("settings") ?: JSONObject()
    private fun pin(): String? = requireNotNull(disk.read("identity")).optString("committeePin").ifEmpty { null }
    private fun rpc() = Rpc(settings().optString("endpoint", identity.endpoint), log, pin())

    /** Never silently re-label legacy snapshots as verified. */
    fun pinCommittee(value: String) = synchronized(network) {
        val normalized = value.unhex(32).hex()
        require(disk.ids().isEmpty() && pending() == null) { "Комитет задаётся до первого плана" }
        disk.update("identity") { it.put("committeePin", normalized) }
        Unit
    }

    fun fetchProof(id: String, trusted: String): Pair<ByteArray, Witness> = synchronized(network) {
        val saved = pin()
        require(saved == null || saved == trusted) { "Другой комитет" }
        val raw = requireNotNull(rpc().proof(id)) { "Нет доказательства для плана" }
        val w = Witness.verify(raw, trusted, id, chain)
        val old = requireNotNull(disk.read(id)).snapshot(id, chain)
        w.snapshot.follows(old)
        raw to w
    }
    private fun pending() = settings().optJSONObject("pending")

    fun view(): WalletView {
        val s = settings()
        val id = s.optString("selected")
        val rec = if (id.isEmpty()) null else disk.read(id)
        val funds = s.optJSONObject("account")?.let {
            Funds(it.getLong("available"), it.getLong("locked"), it.getLong("nonce"),
                it.getBoolean("frozen"), it.getLong("height"))
        }
        val snapshot = rec?.snapshot(id, chain)
        val height = maxOf(s.optLong("tip", 0), funds?.height ?: 0L, snapshot?.height ?: 0L)
        return WalletView(
            s.optString("endpoint", identity.endpoint), funds, height, id, disk.ids(),
            snapshot, rec?.has("in") == true,
            if (rec?.has("out") == true) rec.getInt("to") else null,
            rec?.has("receipt") == true, s.optJSONObject("pending")?.getString("kind"),
            rec?.optLong("observed"), pin()
        )
    }

    fun select(id: String) {
        requireNotNull(disk.read(id))
        disk.update("settings") { it.put("selected", id) }
    }

    fun endpoint(address: String) = synchronized(network) {
        val client = Rpc(address, log)
        tip(client)
        disk.update("settings") { it.put("endpoint", address.trim()) }
        updateFunds(client)
    }

    private fun tip(client: Rpc): Tip {
        val tip = client.tip()
        require(tip.chain == chain) { "Другая сеть" }
        require(tip.fee == identity.fee) { "Изменена базовая комиссия" }
        disk.update("settings") { s ->
            require(tip.height >= s.optLong("tip", 0)) { "RPC отстаёт от сохранённой высоты" }
            s.put("tip", tip.height)
        }
        return tip
    }

    private fun updateFunds(client: Rpc): Funds? {
        val funds = client.funds(policy)
        disk.update("settings") { s ->
            val old = s.optJSONObject("account")
            if (funds == null) {
                require(old == null) { "RPC потерял зарегистрированный аккаунт" }
            } else {
                if (old != null) require(funds.height >= old.getLong("height") && funds.nonce >= old.getLong("nonce"))
                require(funds.height >= s.optLong("tip", 0)) { "Баланс со старой высоты" }
                s.put("tip", funds.height)
                s.put("account", JSONObject().put("available", funds.available).put("locked", funds.locked)
                    .put("nonce", funds.nonce).put("frozen", funds.frozen).put("height", funds.height))
            }
        }
        return funds
    }

    private fun spendable(client: Rpc, amount: Long): Funds {
        val f = requireNotNull(updateFunds(client)) { "Нужна регистрация аккаунта" }
        require(!f.frozen && f.available >= amount) { "Аккаунт заморожен или не хватает CRX" }
        return f
    }

    private fun remember(snap: Snapshot) {
        val h = settings().optLong("tip", 0)
        require(snap.height >= h) { "Снимок плана со старой высоты" }
        slots.cache(snap)
        if (snap.height > h) disk.update("settings") { it.put("tip", snap.height) }
    }

    private fun cache(client: Rpc, id: String): Snapshot {
        val snap = requireNotNull(client.plan(id, chain)) { "План не найден в финализированном блоке" }
        remember(snap)
        return snap
    }

    fun importPlan(raw: String): Snapshot = synchronized(network) {
        val id = raw.unhex(32).hex()
        val client = rpc()
        tip(client)
        val snap = cache(client, id)
        select(id)
        snap
    }

    private fun signAndSend(client: Rpc, tip: Tip, plan: Plan, nonce: Long, fee: Long, op: ByteArray): Boolean {
        require(pending() == null) { "Сначала синхронизируйте предыдущую транзакцию" }
        require(plan.deadline - tip.height >= 2) { "Нет времени для включения до H" }
        val kind = String(op, 0, 4, Charsets.US_ASCII)
        val signed = timed(log, "SIGN", "$kind · Ed25519 и ML-DSA-65") {
            identity.hot.transaction(chain, nonce, fee, op)
        }
        val entry = JSONObject().put("plan", plan.id.hex()).put("expires", plan.deadline).put("nonce", nonce)
            .put("kind", kind).put("op", op.hex()).put("signed", signed.hex())
        disk.update("settings") { it.put("pending", entry) }
        wake()
        return deliver(client, entry, fresh = true)
    }

    private fun clear() { disk.update("settings") { it.remove("pending") } }

    /** Re-query finalized state before all retries. A mempool reply is never a receipt. */
    private fun deliver(client: Rpc, entry: JSONObject, fresh: Boolean): Boolean {
        val id = entry.getString("plan")
        val kind = entry.getString("kind")
        val nonce = entry.getLong("nonce")
        fun observed(): Boolean {
            val snap = client.plan(id, chain) ?: return false
            remember(snap)
            val ok = when (kind) {
                "CFP1" -> snap.plan.encode().contentEquals(entry.bin("op"))
                "CFB1" -> snap.book.rows[snap.plan.index(policy.account)] != null
                "CFR1" -> Route.decode(entry.bin("op")).included(snap.edges)
                else -> error("Операция в очереди повреждена")
            }
            if (ok || snap.closed) {
                if (kind == "CFP1") select(id)
                clear()
                log("L1", "$kind · H=${snap.height} · ${if (ok) "подтверждено" else "срок истёк"}")
                return true
            }
            return false
        }
        if (!fresh) {
            if (observed()) return true
            val h = tip(client).height
            val f = updateFunds(client)
            if (h >= entry.getLong("expires") || (f != null && f.nonce > nonce)) {
                if (observed()) return true
                clear()
                log("L1", "Истёк срок или занят nonce · проверяем актуальные пути")
                return true
            }
        }
        try {
            client.submit(entry.bin("signed"))
        } catch (e: RpcFailure) {
            if (observed()) return true
            if (e.code == -32000) {
                // Node explicitly refused this submission. Do not retry a rejected Open/Bind automatically.
                clear()
            }
            throw e
        }
        repeat(15) {
            Thread.sleep(400)
            if (observed()) return true
        }
        log("L1", "Подача принята · блок ещё не подтверждён")
        return false
    }

    fun open(vertices: List<Vertex>, lifetime: Long): String = synchronized(network) {
        require(lifetime in 9L..604800L) { "Срок от 9 до 604800 блоков" }
        val client = rpc()
        val tip = tip(client)
        require(vertices.first().account.contentEquals(policy.account))
        val preview = Plan(chain, 0, Math.addExact(tip.height, lifetime), vertices)
        val fee = Math.multiplyExact(tip.fee, 1L + preview.n)
        val f = spendable(client, Math.addExact(preview.reserve, fee))
        val plan = Plan(chain, f.nonce, preview.deadline, vertices)
        signAndSend(client, tip, plan, f.nonce, fee, plan.encode())
        updateFunds(client)
        plan.id.hex()
    }

    fun bind(id: String) = synchronized(network) {
        val client = rpc()
        val tip = tip(client)
        val snap = cache(client, id)
        val plan = snap.plan
        val me = plan.index(policy.account)
        require(!snap.closed && snap.book.rows[me] == null) { "Закрыто или уже привязано" }
        val f = spendable(client, tip.fee)
        val op = timed(log, "BIND", "Обязательства #$me и доказательство P-256") { Binding.create(plan, me, device) }
        signAndSend(client, tip, plan, f.nonce, tip.fee, op)
        updateFunds(client)
    }

    /** Returns true while a proof or signed outbox entry still needs submission. */
    fun sync(): Boolean = synchronized(network) {
        val client = rpc()
        tip(client)
        updateFunds(client)
        pending()?.let { if (!deliver(client, it, fresh = false)) return@synchronized true }
        // A bad or unavailable plan must not prevent another recipient from getting paid.
        // Never skip an ambiguous signed outbox entry or reuse its nonce.
        var problem: Exception? = null
        fun <T> inspect(block: () -> T): T? = try {
            block()
        } catch (e: Exception) {
            if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
            log("ERROR", "Сверка плана · ${e.javaClass.simpleName}")
            if (problem == null) problem = e
            null
        }
        data class Candidate(val id: String, val due: Boolean, val deadline: Long)
        val queue = disk.ids().mapNotNull { id ->
            inspect {
                val rec = requireNotNull(disk.read(id))
                val snap = rec.snapshot(id, chain)
                if (snap.closed) null else Candidate(id, slots.due(rec, snap) != null, snap.plan.deadline)
            }
        }.sortedWith(compareByDescending<Candidate> { it.due }.thenBy { it.deadline })
        for (item in queue) {
            val (snap, due) = inspect {
                val snap = cache(client, item.id)
                snap to slots.due(requireNotNull(disk.read(item.id)), snap)
            } ?: continue
            if (due == null) continue
            val top = tip(client)
            if (top.height + 1 >= snap.plan.deadline) {
                log("L1", "Путь не успевает до H=${snap.plan.deadline}")
                continue
            }
            val f = spendable(client, top.fee)
            log("RELAY", "${due.hops} переходов · комиссия ${top.fee} базовых единиц")
            if (!signAndSend(client, top, snap.plan, f.nonce, top.fee, due.encode())) return@synchronized true
        }
        updateFunds(client)
        problem?.let { throw it }
        pending() != null
    }
}
