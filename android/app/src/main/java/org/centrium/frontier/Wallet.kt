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
            require(disk.read("identity") == null && disk.ids().isEmpty()) { "A wallet already exists" }
            require(tip.fee in 1..UNIT && tip.chain >= 0)
            var sealedHot = byteArrayOf()
            var sealedRecovery = byteArrayOf()
            val policy = timed(log, "KEY", "Generating Ed25519, ML-DSA-65 and SLH-DSA-SHA2-192s") {
                Policy.generate({ sealedHot = disk.seal("hot", it) }, { sealedRecovery = disk.seal("slh", it) })
            }
            val registration = timed(log, "SIGN", "Account proof of ownership") {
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
            val root = requireNotNull(disk.read("identity")) { "Wallet not found" }
            require(root.bin("point").contentEquals(device.point)) { "Device key changed" }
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
    val endpoint: String,
    val funds: Funds?,
    val height: Long,
    val selected: String,
    val ids: List<String>,
    val snapshot: Snapshot?,
    val received: Boolean,
    val sentTo: Int?,
    val receipt: Boolean,
    val pending: String?,
    val lastSeen: Long?,
    val pin: String?,
    val corruptedPlans: List<String> = emptyList(),
    val storageError: String? = null,
    val orders: List<OrderRecord> = emptyList(),
    val activities: List<ActivityItem> = emptyList(),
    val tooLateToSubmit: Boolean = false,
    val canExportCfr: Boolean = false,
    val lastSyncedAt: Long? = null,
    val online: List<OnlineRecord> = emptyList(),
    val held: List<HeldTransfer> = emptyList()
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
    private val orderRegister = OrderRegister(disk)
    private val activityStore = ActivityStore(disk)

    @Volatile
    var lastSyncHitCutoff: Boolean = false
        private set

    private fun settings() = disk.read("settings") ?: JSONObject()
    private fun pin(): String? = requireNotNull(disk.read("identity")).optString("committeePin").ifEmpty { null }
    private fun rpc() = Rpc(settings().optString("endpoint", identity.endpoint), log, pin())

    /** Never silently re-label legacy snapshots as verified. */
    fun pinCommittee(value: String) = synchronized(network) {
        val normalized = value.unhex(32).hex()
        require(disk.ids().isEmpty() && pending() == null) { "Pin the committee before the first plan" }
        disk.update("identity") { it.put("committeePin", normalized) }
        Unit
    }

    fun fetchProof(id: String, trusted: String): Pair<ByteArray, Witness> = synchronized(network) {
        val saved = pin()
        require(saved == null || saved == trusted) { "Different committee" }
        val raw = rpc().proof(id) ?: throw IllegalStateException("Proof unavailable for this plan")
        val w = Witness.verify(raw, trusted, id, chain)
        val old = requireNotNull(disk.read(id)).snapshot(id, chain)
        w.snapshot.follows(old)
        runCatching { activityStore.recordVerifiedProof(id, w.snapshot.height, w.snapshot.paid) }
        raw to w
    }

    private fun pending() = settings().optJSONObject("pending")

    fun view(): WalletView {
        val errors = mutableListOf<String>()
        val s = try {
            settings()
        } catch (e: Exception) {
            if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
            errors.add("settings")
            Inspector.error("Settings journal", e)
            JSONObject()
        }
        val corruptedPlans = mutableListOf<String>()
        val healthyPlans = mutableListOf<Triple<String, JSONObject, Snapshot>>()
        for (planId in disk.ids()) {
            try {
                val rec = disk.read(planId) ?: continue
                val snap = rec.snapshot(planId, chain)
                snap.plan.index(policy.account)
                healthyPlans.add(Triple(planId, rec, snap))
            } catch (e: Exception) {
                if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
                corruptedPlans.add(planId)
                log("ERROR", "Corrupt plan ${planId.take(12)} · ${e.javaClass.simpleName}")
            }
        }
        val rawSelected = s.optString("selected")
        val selectedEntry = healthyPlans.firstOrNull { it.first == rawSelected }
        val id = selectedEntry?.first ?: ""
        val rec = selectedEntry?.second
        val snapshot = selectedEntry?.third
        val funds = try {
            s.optJSONObject("account")?.let {
                Funds(
                    it.getLong("available"), it.getLong("locked"), it.getLong("nonce"),
                    it.getBoolean("frozen"), it.getLong("height")
                )
            }
        } catch (e: Exception) {
            errors.add("account")
            Inspector.error("Account cache", e)
            null
        }
        val maxPlanHeight = healthyPlans.maxOfOrNull { it.third.height } ?: 0L
        val height = maxOf(s.optLong("tip", 0), funds?.height ?: 0L, snapshot?.height ?: 0L, maxPlanHeight)
        val currentPin = try {
            pin()
        } catch (e: Exception) {
            errors.add("identity")
            Inspector.error("Identity journal", e)
            null
        }
        val orders = try {
            orderRegister.list()
        } catch (e: Exception) {
            if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
            errors.add("orders")
            Inspector.error("Orders journal", e)
            emptyList()
        }
        val metaMap = try {
            activityStore.readMetaMap()
        } catch (e: Exception) {
            if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
            errors.add("activity")
            Inspector.error("Activity journal", e)
            emptyMap()
        }
        val pendingPlan = try {
            s.optJSONObject("pending")?.optString("plan")?.ifBlank { null }
        } catch (_: Exception) {
            null
        }
        val activities = try {
            activityStore.project(
                plans = healthyPlans.map { it.first to it.second },
                pendingPlanId = pendingPlan,
                orders = orders,
                account = policy.account,
                chain = chain,
                pin = currentPin,
                fee = identity.fee,
                metaMap = metaMap
            )
        } catch (e: Exception) {
            if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
            errors.add("activity")
            Inspector.error("Activity projection", e)
            emptyList()
        }
        val storageError = when {
            corruptedPlans.isNotEmpty() && errors.isNotEmpty() ->
                "Storage error · ${corruptedPlans.size} corrupted plan file(s) and ${errors.joinToString()} journal"
            corruptedPlans.isNotEmpty() ->
                "Storage error · ${corruptedPlans.size} corrupted plan file(s) preserved"
            errors.isNotEmpty() ->
                "Storage error · ${errors.joinToString()} journal unreadable"
            else -> null
        }
        val me = snapshot?.plan?.let { runCatching { it.index(policy.account) }.getOrNull() }
        val tooLateToSubmit = snapshot != null && !snapshot.closed && !canInclude(height, snapshot.plan.deadline)
        val canExportCfr = snapshot != null && !snapshot.closed && snapshot.ready &&
            rec?.optionalBytes("path") != null && me != null && (snapshot.plan.sinks and bit(me) != 0)
        val lastSyncedAt = s.optLong("lastSyncedAt").takeIf { it > 0L }

        return WalletView(
            endpoint = s.optString("endpoint", identity.endpoint),
            funds = funds,
            height = height,
            selected = id,
            ids = healthyPlans.map { it.first },
            snapshot = snapshot,
            received = rec?.has("in") == true,
            sentTo = if (rec?.has("out") == true) rec.getInt("to") else null,
            receipt = rec?.has("receipt") == true,
            pending = s.optJSONObject("pending")?.optString("kind")?.ifBlank { null },
            lastSeen = rec?.optLong("observed")?.takeIf { it > 0L },
            pin = currentPin,
            corruptedPlans = corruptedPlans,
            storageError = storageError,
            orders = orders,
            activities = activities,
            tooLateToSubmit = tooLateToSubmit,
            canExportCfr = canExportCfr,
            lastSyncedAt = lastSyncedAt,
            online = onlineRecords(s),
            held = heldTransfers(s)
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
        require(tip.chain == chain) { "Wrong network" }
        require(tip.fee == identity.fee) { "Base fee changed" }
        disk.update("settings") { s ->
            val saved = s.optLong("tip", 0)
            require(tip.height >= saved) { "RPC behind saved height · saved $saved, node ${tip.height}" }
            s.put("tip", tip.height).put("lastSyncedAt", System.currentTimeMillis())
        }
        return tip
    }

    private fun updateFunds(client: Rpc): Funds? {
        val funds = client.funds(policy)
        disk.update("settings") { s ->
            val old = s.optJSONObject("account")
            val saved = s.optLong("tip", 0)
            if (funds == null) {
                require(old == null) { "RPC cannot find the registered account" }
            } else {
                if (old != null) require(funds.height >= old.getLong("height") && funds.nonce >= old.getLong("nonce")) {
                    "RPC behind saved height · account nonce or height regressed"
                }
                require(funds.height >= saved) { "RPC behind saved height · balance at ${funds.height}, saved $saved" }
                s.put("tip", funds.height).put("lastSyncedAt", System.currentTimeMillis())
                s.put("account", JSONObject().put("available", funds.available).put("locked", funds.locked)
                    .put("nonce", funds.nonce).put("frozen", funds.frozen).put("height", funds.height))
            }
        }
        return funds
    }

    private fun spendable(client: Rpc, amount: Long): Funds {
        val f = requireNotNull(updateFunds(client)) { "Register your account first" }
        require(!f.frozen && f.available >= amount) { "Account frozen or insufficient CRX" }
        return f
    }

    private fun remember(snap: Snapshot) {
        val h = settings().optLong("tip", 0)
        require(snap.height >= h) { "RPC behind saved height · snapshot at ${snap.height}, saved $h" }
        slots.cache(snap)
        if (snap.height > h) disk.update("settings") { it.put("tip", snap.height) }
    }

    private fun cache(client: Rpc, id: String, expectedPlanBytes: ByteArray? = null): Snapshot {
        val snap = client.plan(id, chain) ?: throw IllegalStateException("Plan missing from finalized state")
        if (expectedPlanBytes != null) {
            require(snap.plan.encode().contentEquals(expectedPlanBytes)) { "Tampered plan payload" }
        }
        remember(snap)
        return snap
    }

    fun importPlan(raw: String, expectedPlanBytes: ByteArray? = null): Snapshot = synchronized(network) {
        val id = raw.unhex(32).hex()
        val client = rpc()
        tip(client)
        val snap = cache(client, id, expectedPlanBytes)
        select(id)
        snap
    }

    private fun signAndSend(client: Rpc, tip: Tip, plan: Plan, nonce: Long, fee: Long, op: ByteArray): Boolean {
        require(pending() == null) { "Sync the previous transaction first" }
        require(canInclude(tip.height, plan.deadline)) {
            "Too late to submit · path cannot arrive before block ${plan.deadline}"
        }
        val kind = String(op, 0, 4, Charsets.US_ASCII)
        val signed = timed(log, "SIGN", "$kind · Ed25519 and ML-DSA-65") {
            identity.hot.transaction(chain, nonce, fee, op)
        }
        val entry = JSONObject().put("plan", plan.id.hex()).put("expires", plan.deadline).put("nonce", nonce)
            .put("kind", kind).put("fee", fee).put("op", op.hex()).put("signed", signed.hex())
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
        val fee = entry.optLong("fee", identity.fee)
        fun observed(): Boolean {
            val snap = client.plan(id, chain) ?: return false
            remember(snap)
            val ok = when (kind) {
                "CFP1" -> snap.plan.encode().contentEquals(entry.bin("op"))
                "CFB1" -> snap.book.rows[snap.plan.index(policy.account)] != null
                "CFR1" -> Route.decode(entry.bin("op")).included(snap.edges)
                else -> error("Corrupt queued transaction")
            }
            if (ok || snap.closed) {
                if (kind == "CFP1") select(id)
                clear()
                log("L1", "$kind · H=${snap.height} · ${if (ok) "confirmed" else "expired"}")
                return true
            }
            return false
        }
        if (!fresh) {
            if (observed()) return true
            val h = tip(client).height
            val expires = entry.getLong("expires")
            val f = updateFunds(client)
            if (!canInclude(h, expires) || (f != null && f.nonce > nonce)) {
                if (observed()) return true
                clear()
                if (!canInclude(h, expires)) {
                    lastSyncHitCutoff = true
                    log("L1", "Too late to submit · path cannot arrive before block $expires")
                } else {
                    log("L1", "Deadline passed or nonce taken · checking current paths")
                }
                return true
            }
        }
        try {
            val txHash = client.submit(entry.bin("signed"))
            runCatching { activityStore.recordSubmission(id, kind, txHash, fee) }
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
        log("L1", "Submission accepted · awaiting confirmation")
        return false
    }

    fun open(vertices: List<Vertex>, lifetime: Long): String = synchronized(network) {
        require(lifetime in 9L..604800L) { "Duration must be 9 to 604,800 blocks" }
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
        require(!snap.closed && snap.book.rows[me] == null) { "Closed or already bound" }
        require(canInclude(maxOf(tip.height, snap.height), plan.deadline)) {
            "Too late to submit · inclusion requires a block before ${plan.deadline}"
        }
        val f = spendable(client, tip.fee)
        val op = timed(log, "BIND", "Commitments #$me and P-256 proof") { Binding.create(plan, me, device) }
        signAndSend(client, tip, plan, f.nonce, tip.fee, op)
        updateFunds(client)
    }

    fun send(to: String, amount: Long) = synchronized(network) {
        require(pending() == null) { "Sync the previous transaction first" }
        val recipient = to.unhex(32)
        require(amount > 0 && !recipient.contentEquals(policy.account)) { "Check amount and recipient" }
        val client = rpc()
        val fee = tip(client).fee
        val account = spendable(client, Math.addExact(amount, fee))
        client.requireRecipient(recipient.hex(), account.height)
        val signed = identity.hot.transfer(chain, account.nonce, fee, recipient, amount)
        submitCore(client, account, signed, recipient.hex(), amount, null)
    }

    fun cancel(held: HeldTransfer) = synchronized(network) {
        require(pending() == null) { "Sync the previous transaction first" }
        val client = rpc()
        val fee = tip(client).fee
        val account = requireNotNull(updateFunds(client)) { "Register your account first" }
        require(held in client.outgoing(policy.account.hex(), account.height)) { "Transfer no longer pending" }
        require(canInclude(tip(client).height, held.release)) { "Too late to cancel" }
        require(Math.addExact(account.available, held.amount) >= fee) { "Insufficient fee" }
        val signed = identity.hot.cancelPending(chain, account.nonce, fee, held.id.unhex(32))
        submitCore(client, account, signed, held.to, held.amount, held)
    }

    private fun submitCore(client: Rpc, account: Funds, signed: ByteArray, to: String, amount: Long, held: HeldTransfer?): Boolean {
        // Check node support before committing the operation to automatic delivery.
        val hash = signed.transactionHash()
        require(client.txHeight(hash) == null) { "Transaction already included" }
        val op = OnlineRecord(hash, to, amount, identity.fee, System.currentTimeMillis(), held?.id)
        val entry = JSONObject().put("kind", op.kind).put("nonce", account.nonce)
            .put("signed", signed.hex()).put("online", op.json())
        if (held != null) entry.put("expires", held.release)
        disk.update("settings") { it.put("pending", entry) }
        wake()
        val done = deliverCore(client, entry, account, true)
        if (done) {
            try {
                refreshOnline(client)
            } catch (e: Exception) {
                if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
                // The submission outcome is already durable. Do not suggest a second send.
                log("ERROR", "Refresh after inclusion · ${e.javaClass.simpleName}")
                wake()
            }
        }
        return done
    }

    private fun deliverCore(client: Rpc, entry: JSONObject, funds: Funds, fresh: Boolean): Boolean {
        val signed = entry.bin("signed")
        val op = OnlineRecord.read(entry.getJSONObject("online"))
        require(signed.transactionHash() == op.hash)
        val nonce = entry.getLong("nonce")
        fun finish(height: Long?, reason: String): Boolean {
            disk.update("settings") { s ->
                require(s.getJSONObject("pending").getLong("nonce") == nonce)
                recordOnline(s, op.copy(height = height, status = reason))
                s.remove("pending")
            }
            return true
        }
        fun observed(): Boolean {
            val height = client.txHeight(op.hash) ?: return false
            return finish(height, "Included")
        }
        if (!fresh) {
            if (observed()) return true
            if (funds.nonce > nonce) {
                // The state can commit slightly before the block index.
                if (client.tip().height < funds.height) return false
                return observed() || finish(null, "Nonce used · outcome unknown")
            }
            require(funds.nonce == nonce) { "RPC behind saved nonce" }
        }
        if (op.cancelId != null && !canInclude(client.tip().height, entry.getLong("expires"))) {
            return observed() || finish(null, "Cancellation window closed · check status")
        }
        try {
            client.submit(signed, if (op.cancelId == null) 1 else 0)
        } catch (e: RpcFailure) {
            if (observed()) return true
            if (fresh && e.code == -32000) finish(null, "Rejected by node")
            throw e
        }
        repeat(12) {
            Thread.sleep(350)
            if (observed()) return true
        }
        return false
    }

    /** Returns true while a proof or signed outbox entry still needs submission. */
    fun sync(): Boolean = synchronized(network) {
        lastSyncHitCutoff = false
        val client = rpc()
        tip(client)
        val funds = updateFunds(client)
        pending()?.let {
            val done = if (it.has("online")) deliverCore(client, it, requireNotNull(funds), false)
                else deliver(client, it, fresh = false)
            if (!done) return@synchronized true
        }
        // A bad or unavailable plan must not prevent another recipient from getting paid.
        // Never skip an ambiguous signed outbox entry or reuse its nonce.
        var problem: Exception? = null
        fun <T> inspect(block: () -> T): T? = try {
            block()
        } catch (e: Exception) {
            if (e is InterruptedException || e is java.util.concurrent.CancellationException) throw e
            log("ERROR", "Plan sync · ${e.javaClass.simpleName}")
            if (problem == null) problem = e
            null
        }
        data class Candidate(val id: String, val due: Boolean, val deadline: Long)
        val queue = disk.ids().mapNotNull { id ->
            inspect {
                val rec = requireNotNull(disk.read(id))
                val snap = rec.snapshot(id, chain)
                if (snap.closed) null else {
                    val hasUnincludedPath = slots.due(rec, snap) != null || run {
                        val bytes = rec.optionalBytes("relay") ?: rec.optionalBytes("path")
                        bytes != null && runCatching {
                            val r = Route.decode(bytes)
                            snap.ready && !r.included(snap.edges)
                        }.getOrDefault(false)
                    }
                    Candidate(id, hasUnincludedPath, snap.plan.deadline)
                }
            }
        }.sortedWith(compareByDescending<Candidate> { it.due }.thenBy { it.deadline })
        for (item in queue) {
            val fetched = inspect {
                val snap = cache(client, item.id)
                val rec = requireNotNull(disk.read(item.id))
                Triple(snap, rec, slots.due(rec, snap))
            } ?: continue
            val (snap, rec, due) = fetched
            val tipHeight = tip(client).height
            val hasPendingPath = item.due || (!snap.closed && run {
                val bytes = rec.optionalBytes("relay") ?: rec.optionalBytes("path")
                bytes != null && runCatching {
                    val r = Route.decode(bytes)
                    snap.ready && !r.included(snap.edges)
                }.getOrDefault(false)
            })
            if (!snap.closed && hasPendingPath && !canInclude(maxOf(tipHeight, snap.height), snap.plan.deadline)) {
                log("L1", "Too late to submit · path cannot arrive before block ${snap.plan.deadline}")
                lastSyncHitCutoff = true
                continue
            }
            if (due == null) continue
            val top = tip(client)
            if (!canInclude(maxOf(top.height, snap.height), snap.plan.deadline)) {
                log("L1", "Too late to submit · path cannot arrive before block ${snap.plan.deadline}")
                lastSyncHitCutoff = true
                continue
            }
            val f = spendable(client, top.fee)
            log("RELAY", "${due.hops} hops · fee ${top.fee} base units")
            if (!signAndSend(client, top, snap.plan, f.nonce, top.fee, due.encode())) return@synchronized true
        }
        refreshOnline(client)
        problem?.let { throw it }
        pending() != null
    }

    private fun refreshOnline(client: Rpc) {
        val account = updateFunds(client) ?: return
        val held = if (account.locked == 0L) emptyList() else client.outgoing(policy.account.hex(), account.height)
        disk.update("settings") { it.put("held", org.json.JSONArray(held.map { x -> x.json() })) }
    }

    fun prepareRouteCfr(id: String): ByteArray {
        val normId = id.unhex(32).hex()
        val rec = requireNotNull(disk.read(normId)) { "Plan not found" }
        val snap = rec.snapshot(normId, chain)
        require(!snap.closed && snap.ready) { "Route export requires an open, ready plan" }
        val me = snap.plan.index(policy.account)
        require(snap.plan.sinks and bit(me) != 0) { "Only a final recipient can export a .cfr route" }
        val pathBytes = requireNotNull(rec.optionalBytes("path")) { "No received payment path to export" }
        val route = Route.decode(pathBytes).also { it.verify(snap.book) }
        require(route.target == me) { "Route target mismatch" }
        return route.encode()
    }

    fun createOrder(
        orderId: String,
        planId: String,
        amount: Long,
        minHeight: Long,
        pin: String? = null
    ): OrderRecord {
        val effectivePin = pin?.trim()?.takeIf { it.isNotEmpty() } ?: pin()
            ?: throw IllegalArgumentException("Enter the 64-hex committee pin")
        return orderRegister.createOrder(
            orderId = orderId,
            chain = chain,
            planId = planId,
            recipient = policy.account.hex(),
            expectedAmount = amount,
            minHeight = minHeight,
            pin = effectivePin
        )
    }

    fun acceptOrderProof(orderId: String, rawCfw: ByteArray): OrderImportResult {
        val res = orderRegister.acceptProof(orderId, rawCfw)
        val o = res.order
        val tag = if (res is OrderImportResult.Accepted) "accepted" else "duplicate"
        log("CFW1", "Order ${o.orderId.take(24)} · height=${o.verifiedHeight ?: 0} · $tag")
        o.verifiedHeight?.let { h ->
            runCatching {
                val rec = disk.read(o.planId)
                val slot = rec?.snapshot(o.planId, chain)?.plan?.index(policy.account)
                if (slot != null) activityStore.recordVerifiedProof(o.planId, h, bit(slot))
            }
        }
        return res
    }

    fun markOrderFulfilled(orderId: String): OrderRecord = orderRegister.markFulfilled(orderId)

    internal data class WalletPreferences(
        val reduceMotion: Boolean = false,
        val haptics: Boolean = true,
        val hideBalance: Boolean = false,
        val deadlineAlerts: Boolean = true
    )

    fun readPreferences(): WalletPreferences {
        val s = try { settings() } catch (_: Exception) { JSONObject() }
        return WalletPreferences(
            reduceMotion = s.optBoolean("reduceMotion", false),
            haptics = s.optBoolean("haptics", true),
            hideBalance = s.optBoolean("hideBalance", false),
            deadlineAlerts = s.optBoolean("deadlineAlerts", true)
        )
    }

    fun preferences(): Triple<Boolean, Boolean, Boolean> = readPreferences().let {
        Triple(it.reduceMotion, it.haptics, it.hideBalance)
    }

    fun setPreferences(
        reduceMotion: Boolean,
        haptics: Boolean,
        hideBalance: Boolean,
        deadlineAlerts: Boolean = readPreferences().deadlineAlerts
    ) {
        disk.update("settings") { s ->
            s.put("reduceMotion", reduceMotion)
                .put("haptics", haptics)
                .put("hideBalance", hideBalance)
                .put("deadlineAlerts", deadlineAlerts)
        }
    }
}
