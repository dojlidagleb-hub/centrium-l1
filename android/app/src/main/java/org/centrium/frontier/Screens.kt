package org.centrium.frontier

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private fun stamp(ms: Long) = DateTimeFormatter.ofPattern("d MMM uuuu · HH:mm", java.util.Locale.ENGLISH).withZone(ZoneId.systemDefault())
    .format(Instant.ofEpochMilli(ms))

private fun String.shortId() = take(8) + "…" + takeLast(6)

@Composable
private fun Hero(heading: String, figure: String, foot: String) {
    Box(Modifier.fillMaxWidth().background(
        Brush.linearGradient(listOf(Color(0xFF143D40), Color(0xFF172E46), Color(0xFF172334))), RoundedCornerShape(24.dp)
    )) {
        Canvas(Modifier.matchParentSize()) {
            val center = Offset(size.width * .86f, size.height * .50f)
            for (i in 1..3) drawCircle(Mint.copy(alpha = .14f), i * 13.dp.toPx(), center, style = Stroke(1.dp.toPx()))
            drawCircle(Mint.copy(alpha = .65f), 3.dp.toPx(), center)
        }
        Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
            Text(heading, color = Mint, fontWeight = FontWeight.Medium, fontSize = 14.sp)
            Text(figure, fontWeight = FontWeight.SemiBold, fontSize = if (figure.length > 14) 25.sp else 32.sp,
                lineHeight = 38.sp, letterSpacing = (-.6).sp)
            Hint(foot, Light)
        }
    }
}

@Composable
internal fun Welcome(model: WalletModel, tab: String, showSample: () -> Unit) {
    var address by rememberSaveable { mutableStateOf(LOCAL_RPC) }
    var offline by rememberSaveable { mutableStateOf(false) }
    var setup by rememberSaveable { mutableStateOf(tab != "Wallet") }
    if (tab == "Wallet") {
        PanelBox(Modifier.background(Brush.linearGradient(listOf(Color(0xFF153A37), Color(0xFF202E47))),
            RoundedCornerShape(22.dp)), transparent = true) {
            Status("OFFLINE DEMO")
            Text("Can you prove a payment in airplane mode?", style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.SemiBold)
            Hint("Check a real testnet receipt on this phone. No account, Bluetooth or internet needed.", Light)
            Action("Verify sample receipt", onClick = showSample)
        }
        if (!setup) {
            PanelBox {
                Text("Pay another phone", style = MaterialTheme.typography.titleLarge)
                Hint("Set up a plan online, exchange over Bluetooth, then reconnect to settle before the deadline.")
                OutlinedButton(onClick = { setup = true }, modifier = Modifier.fillMaxWidth()) { Text("Set up a wallet") }
            }
            Hint("Test network only. Use test CRX with no real value.", Amber)
            return
        }
    } else {
        Head(if (tab == "Plans") "Prepare a payment plan" else "Pay over Bluetooth")
        Hint(if (tab == "Plans") "Create a wallet first. Then open a plan or join an existing one."
            else "You need a wallet and a prepared plan before you can send or receive offline.")
    }
    PanelBox {
        Text("New wallet", style = MaterialTheme.typography.titleLarge)
        Hint("Test CRX only. Keys stay on this device. Uninstalling or clearing app data will remove access.", Amber)
        Field("Trusted RPC", address, { address = it })
        Hint("Setup sends your public P-256 certificate chain to the server. The server checks Google's revocation list. Private keys stay on this phone.")
        Action("Connect & create wallet", address.isNotBlank()) { model.create(address, false) }
        OutlinedButton(onClick = { offline = true }, modifier = Modifier.fillMaxWidth()) { Text("Create offline · network 1") }
    }
    Hint("For a local node, use adb reverse tcp:27700 tcp:27700. Remote nodes require HTTPS. Your RPC reports the current height.")
    if (offline) Confirm("Create without a server check?",
        "Network 1 · base fee 0.000001 CRX. This key will have no independent attestation at creation. Registration and plan setup need an RPC.",
        "Create", { offline = false }) { model.create(address.ifBlank { LOCAL_RPC }, true) }
}

@Composable
internal fun Home(view: WalletView, installation: Installation, enabled: Boolean, model: WalletModel,
    export: () -> Unit, plans: () -> Unit) {
    val profile = installation.wallet.identity
    val hw = installation.hardware
    val f = view.funds
    var endpoint by rememberSaveable(view.endpoint) { mutableStateOf(view.endpoint) }
    val human = if (f != null) "${f.available.crx()} CRX" else "No data"
    Hero("Available", human, if (f == null) "Sync after registering your account" else "Block ${f.height}  ·  ${f.locked.crx()} CRX locked")
    if (view.pending != null) Status("${view.pending} submitted · awaiting block", Amber)
    if (f?.frozen == true) Status("Account frozen", Coral)
    if (f != null && !f.frozen) Action("Open plans", enabled, plans)
    PanelBox {
        CopyValue("My account", profile.policy.account.hex())
        if (f == null) Hint("Ask the sponsor to register this file with crx-wallet create-account --mobile-public and send test CRX for fees. Then tap Sync.")
        OutlinedButton(onClick = export, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
            Text("Export registration .hex")
        }
        Hint("The file contains your public policy and proof of ownership. It cannot restore this wallet.")
    }
    PanelBox {
        Text("Key security", style = MaterialTheme.typography.titleMedium)
        Metric("P-256 signing", hw.p256)
        Metric("HMAC secrets", hw.mac)
        Metric("AES-GCM storage", hw.aes)
        HorizontalDivider(color = Line)
        val level = profile.attested
        Status(if (level == null) "No remote attestation" else "RPC verified $level at issuance",
            if (level != null) Mint else Amber)
        Hint("${stamp(profile.created)} · P-256. Android KeyInfo reports the levels above. Hybrid signing and SLH-DSA use software keys.")
        if (level != null) Hint("Verified by ${profile.endpoint} when the key was created.")
    }
    PanelBox {
        Text("Testnet ${profile.chain}", style = MaterialTheme.typography.titleMedium)
        Field("Trusted RPC", endpoint, { endpoint = it })
        Metric("Base fee", "${profile.fee.crx()} CRX")
        Hint("Your RPC supplies balances and current height. Set up plan verification under Proof.")
        TextButton(onClick = { model.endpoint(endpoint) }, enabled = enabled && endpoint.isNotBlank()) {
            Text("Check & save RPC")
        }
    }
}

@Composable
internal fun Plans(view: WalletView, identity: Identity, enabled: Boolean, model: WalletModel, exchange: () -> Unit) {
    var mode by rememberSaveable(view.selected) { mutableIntStateOf(0) }
    var id by rememberSaveable { mutableStateOf("") }
    var bind by remember { mutableStateOf(false) }
    Head("Plans")
    if (view.pin == null) Hint("Plans rely on the selected RPC. Use Proof to verify a receipt.", Amber)
    else Status("Simplex signatures required")
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf("Mine", "By ID", "Create").forEachIndexed { index, text ->
            FilterChip(selected = mode == index, onClick = { mode = index }, label = { Text(text) })
        }
    }
    if (mode == 2) {
        NewPlan(identity, enabled && view.funds != null && view.pending == null, model)
        if (view.funds == null) Hint("Register and fund your account, then sync before opening a plan.", Amber)
    } else if (mode == 1) {
        PanelBox {
            Text("Load a plan", style = MaterialTheme.typography.titleMedium)
            Hint("Ask the sponsor for the plan ID. Everyone must bind their keys and sync the plan before going offline.")
            Field("Plan ID · 64 hex characters", id, { id = it }, 2)
            Action("Check & save", enabled && id.isNotBlank()) { model.load(id) }
        }
    } else {
        val snap = view.snapshot
        if (view.ids.isNotEmpty()) {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                view.ids.forEachIndexed { i, key ->
                    FilterChip(selected = key == view.selected, onClick = { model.select(key) }, enabled = enabled,
                        label = { Text("${i + 1}  ·  ${key.take(8)}") })
                }
            }
        }
        if (snap == null) {
            PanelBox {
                Text("Who will you pay?", style = MaterialTheme.typography.titleMedium)
                Hint("The sponsor chooses people, routes and amounts. The reserve covers claims that can be paid together. Each account can receive once per plan.")
                Action("Create a plan", enabled) { mode = 2 }
                TextButton(onClick = { mode = 1 }, enabled = enabled) { Text("I have an ID") }
            }
        } else {
            val me = snap.plan.index(identity.policy.account)
            PlanSummary(view, snap, me)
            if (snap.ready) Action(if (snap.locked == 0L) "Payment & receipt" else "Go to payment", enabled, exchange)
            if (!snap.closed && snap.book.rows[me] == null) {
                Action("Bind my key · #$me", enabled && view.funds != null && view.pending == null) { bind = true }
            }
            if (!snap.ready && !snap.closed) Hint("Once everyone has bound their keys, tap Sync on each device.")
            PanelBox { CopyValue("Plan ID", view.selected) }
            Graph(snap, me)
            if (bind) Confirm(
                "Bind slot #$me?",
                "Fee ${identity.fee.crx()} CRX. Your key and commitments will be public and fixed until the plan closes. Each payment path you submit that enters a block costs another base fee.",
                "Sign", { bind = false }
            ) { model.bind(view.selected) }
        }
    }
}

private fun Plan.describeRisk(q: Liability, paid: Int = 0): String {
    val remaining = q.recipients and paid.inv()
    if (remaining == 0) return "The reserve has been distributed in full."
    val amounts = bits(remaining).joinToString(" + ") { "#$it (${nodes[it].weight.crx()})" }
    return "One maximum payout from the remaining reserve is $amounts = ${weight(remaining).crx()} CRX."
}

@Composable
private fun PlanSummary(view: WalletView, s: Snapshot, me: Int) {
    val plan = s.plan
    val confirmed = s.book.rows.count { it != null }
    val role = if (me == 0) "Sponsor" else "Slot #$me · ${plan.nodes[me].weight.crx()} CRX"
    PanelBox {
        Status(when {
            s.closed -> "Plan closed"
            s.locked == 0L -> "Reserve distributed"
            view.height >= plan.deadline - 1 -> "Deadline passed · sync the plan"
            s.ready -> "Ready to pay"
            else -> "Keys bound  $confirmed / ${plan.n}"
        }, if (s.ready) Mint else Amber)
        Text(role, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
        Metric("Snapshot height", s.height.toString())
        Metric("Closing block", plan.deadline.toString(), Amber)
        Metric("Initial reserve", "${plan.reserve.crx()} CRX")
        Metric("Still locked", "${s.locked.crx()} CRX")
        Metric("Refunded to sponsor", "${s.refunded.crx()} CRX")
        Metric("Paid to recipients", "${plan.weight(s.paid).crx()} CRX", Mint)
        if (plan.n > 2) s.liability?.let { Hint(plan.describeRisk(it, s.paid), Sky) }
        if (s.forks != 0) Hint("Branching detected at ${bits(s.forks).joinToString { "#$it" }}. Payouts share the original reserve.", Coral)
        if (s.paid and bit(me) != 0) Status("Your payout is confirmed")
        else if (s.terminal and bit(me) != 0) Hint("Path included. You will be paid at closing unless you forward it.", Sky)
        else if (s.closed && view.received && s.edges[me] == 0) Hint("Path missed the deadline. No payout.", Coral)
        view.lastSeen?.let { Hint("Last snapshot · ${stamp(it)}") }
    }
}

@Composable
private fun Graph(s: Snapshot, me: Int) {
    PanelBox {
        Text("Participants & routes", style = MaterialTheme.typography.titleMedium)
        for ((i, v) in s.plan.nodes.withIndex()) {
            HorizontalDivider(color = Line)
            val state = when {
                s.paid and bit(i) != 0 -> "paid"
                s.edges[i] != 0 -> "forwarded"
                s.closed -> "closed"
                s.book.rows[i] == null -> "no key"
                else -> "key bound"
            }
            val label = "#$i" + (if (i == me) " · you" else "") + (if (i != 0) " · ${v.weight.crx()} CRX" else " · sponsor")
            Metric(label, state, if (s.book.rows[i] == null && !s.closed) Amber else Sky)
            Text(v.account.hex(), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.sp, color = Muted)
            Hint(if (v.outgoing == 0) "Final recipient" else "Can forward to ${bits(v.outgoing).joinToString { "#$it" }}")
        }
    }
}

@Composable
private fun NewPlan(identity: Identity, enabled: Boolean, model: WalletModel) {
    var advanced by rememberSaveable { mutableStateOf(false) }
    var target by rememberSaveable { mutableStateOf("") }
    var amount by rememberSaveable { mutableStateOf("1") }
    var blocks by rememberSaveable { mutableStateOf("7200") }
    var root by rememberSaveable { mutableStateOf("1") }
    var rows by rememberSaveable { mutableStateOf("") }
    var review by remember { mutableStateOf<Draft?>(null) }
    val result = remember(advanced, target, amount, blocks, root, rows) {
        runCatching {
            val acc = identity.policy.account
            if (advanced) Draft.graph(acc, root, rows, blocks) else Draft.direct(acc, target, amount, blocks)
        }
    }
    PanelBox {
        Text("Plan details", style = MaterialTheme.typography.titleMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Multiple participants", Modifier.weight(1f))
            Switch(checked = advanced, onCheckedChange = { advanced = it })
        }
        if (advanced) {
            Hint("You are #0. Enter destinations from #0 separated by commas. Add one line for each other participant in transfer order, from #1 to #11.")
            Field("Destinations from #0", root, { root = it })
            Hint("Enter account, amount and destinations separated by spaces. For example, paste a 64-character address followed by 2.5 2,3. Use a dash for a final recipient.")
            Field("Accounts, CRX and destinations", rows, { rows = it }, 5)
        } else {
            Field("Recipient address · hex", target, { target = it }, 2)
            Field("Amount · CRX", amount, { amount = it })
        }
        Field("Duration in blocks", blocks, { blocks = it })
        val draft = result.getOrNull()
        if (draft != null) {
            Metric("Reserve", "${draft.reserve.crx()} CRX", Mint)
            if (advanced) {
                Hint(draft.plan.describeRisk(draft.plan.initial), Sky)
                val direct = draft.plan.weight(draft.vertices[0].outgoing)
                if (draft.reserve > direct) {
                    Hint("Branches after the first hop add ${(draft.reserve - direct).crx()} CRX to the reserve.", Amber)
                }
            }
            Metric("Opening fee", "${((1 + draft.vertices.size) * identity.fee).crx()} CRX")
        } else if ((if (advanced) rows else target).isNotBlank()) {
            Hint(result.exceptionOrNull()?.display() ?: "Check plan details", Amber)
        }
        Hint("Payment paths must enter a block before the closing height. A sponsor can have one open plan at a time.")
        Action("Review plan", enabled && draft != null) { review = draft }
    }
    review?.let { d ->
        val fee = (1 + d.vertices.size) * identity.fee
        val details = d.vertices.mapIndexed { i, v ->
            val to = bits(v.outgoing).joinToString { "#$it" }.ifBlank { "end" }
            "#$i · ${v.weight.crx()} CRX → $to\n${v.account.hex()}"
        }.joinToString("\n\n")
        val risk = if (d.plan.n > 2) d.plan.describeRisk(d.plan.initial) + "\n\n" else ""
        Confirm("Lock ${d.reserve.crx()} CRX?",
            "Fee ${fee.crx()} CRX. Duration ${d.lifetime} blocks. The full reserve is at risk. Participants and amounts are public.\n\n$risk$details",
            "Sign", { review = null }) { model.open(d) }
    }
}

@Composable
internal fun ExchangePage(
    view: WalletView, identity: Identity, status: RadioStatus, enabled: Boolean, plans: () -> Unit,
    stop: () -> Unit, exchange: (String, Int?) -> Unit
) {
    val s = view.snapshot
    Head("Bluetooth payment")
    if (s == null) {
        PanelBox {
            Text("Prepare a plan first")
            Hint("Bind your key, wait for everyone else, then save a current snapshot before going offline.")
            Action("Open plans", enabled, plans)
        }
        return
    }
    val me = s.plan.index(identity.policy.account)
    val node = s.plan.nodes[me]
    val targets = bits(node.outgoing)
    var selected by rememberSaveable(view.selected, view.sentTo) {
        mutableIntStateOf(view.sentTo ?: targets.firstOrNull() ?: -1)
    }
    var ask by remember { mutableStateOf(false) }
    val knownHeight = maxOf(view.height, s.height)
    val valid = s.ready && knownHeight < s.plan.deadline - 1
    val isPaid = s.paid and bit(me) != 0
    val included = s.terminal and bit(me) != 0
    val stage = when {
        isPaid -> "Payout confirmed on L1"
        s.closed -> "Plan closed"
        view.receipt -> "Signed ACK received"
        view.sentTo != null -> "Sent · no ACK yet"
        included -> "Path confirmed on L1"
        view.received -> "Incoming path saved"
        !valid -> "Check plan readiness"
        else -> "Ready offline"
    }
    Hero("${view.selected.shortId()}   /   #$me", if (me == 0) "Sponsor" else "${node.weight.crx()} CRX", stage)
    PanelBox {
        Status(if (status.running) "BLE active" else "No active session", if (status.running) Mint else Muted)
        Text(status.text, fontSize = 15.sp)
        if (status.running) Action("Stop session", true, stop)
        Metric("Last known height", "$knownHeight")
        Metric("Include before block", "${s.plan.deadline}", Amber)
        when {
            isPaid -> Hint("You received ${node.weight.crx()} CRX. A repeated receipt cannot generate a second payment.", Mint)
            s.closed -> Hint("Receiving and submission have ended.")
            s.locked == 0L -> Hint("Funds distributed. See Plans for details.")
            else -> Hint("You cannot see the current height offline. An ACK confirms local storage. The path must reach a block before closing for a payout.", Amber)
        }
    }
    if (!valid) {
        Action("Check plan", enabled, plans)
        return
    }
    if (me != 0) {
        PanelBox {
            Text(if (view.received) "Receipt for ${node.weight.crx()} CRX" else "Receive ${node.weight.crx()} CRX",
                style = MaterialTheme.typography.titleMedium)
            if (view.received) Hint("Only this payment can be retried. Do not release goods twice.", Amber)
            else Hint("One incoming slot. Keep this screen open until the path arrives.")
            Action(if (view.received) "Resend receipt" else "Start receiving",
                enabled && (view.received || !s.occupied(me))) { exchange(view.selected, null) }
        }
    }
    if (targets.isNotEmpty()) {
        PanelBox {
            Text(if (me == 0) "Pay" else "Forward payment", style = MaterialTheme.typography.titleMedium)
            for (to in targets) {
                val v = s.plan.nodes[to]
                val allowed = if (view.sentTo == null) !s.occupied(to) else view.sentTo == to
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected == to, onClick = { selected = to }, enabled = enabled && allowed)
                    Column {
                        Text("#$to  ·  ${v.weight.crx()} CRX")
                        Hint(v.account.hex().shortId(), if (allowed) Sky else Muted)
                    }
                }
            }
            if (me != 0 && !view.received) Hint("Receive a payment before forwarding it.")
            if (view.sentTo != null && !view.receipt) Hint("Delivery is uncertain. You can retry only with the same recipient.", Amber)
            if (!view.receipt && selected in targets) {
                val dest = s.plan.nodes[selected]
                Action(if (view.sentTo == null) "Send ${dest.weight.crx()} CRX" else "Retry same packet",
                    enabled && (me == 0 || view.received) && (view.sentTo != null || !s.occupied(selected))) { ask = true }
                if (ask) Confirm(
                    "Send ${dest.weight.crx()} CRX?",
                    "Recipient #$selected\n${dest.account.hex()}\n\nOnce the packet is saved, its destination is final even if the connection drops." +
                        (if (me != 0) " Forwarding gives up your own payout in this plan." else "") +
                        " Each of your submissions included in a block costs ${identity.fee.crx()} CRX.",
                    "Start scanning", { ask = false }
                ) { exchange(view.selected, selected) }
            }
        }
    }
    if (s.locked > 0) Hint("The wallet will try to submit the path when online. Each of your included submissions costs ${identity.fee.crx()} CRX. Tap Sync manually if the deadline is close.")
}
