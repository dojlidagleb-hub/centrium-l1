package org.centrium.frontier

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.unit.dp
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

@Composable
internal fun ProofPage(model: WalletModel, screen: Screen, enabled: Boolean) {
    val view = screen.view
    val fixed = view?.pin
    val result = screen.proof
    var value by rememberSaveable(fixed) { mutableStateOf(fixed ?: result?.takeUnless { it.sample }?.witness?.fingerprint.orEmpty()) }
    val pin = value.trim().lowercase()
    val valid = pin.matches(Regex("[0-9a-f]{64}"))
    val canPin = view != null && view.ids.isEmpty() && view.pending == null
    var confirm by remember { mutableStateOf(false) }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) {
        if (it != null) model.checkFile(it, pin)
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) {
        if (it != null) model.saveProof(it)
    }

    Head(if (result?.sample == true) "Sample receipt" else "Verify a receipt")
    if (result != null && (result.sample || result.witness.fingerprint == pin)) {
        val w = result.witness
        val s = w.snapshot
        val p = s.plan
        PanelBox {
            Status(if (result.sample) "TESTNET SAMPLE  ·  VERIFIED" else "Signatures and state verified")
            Text("${p.weight(s.paid).crx()} CRX", style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Bold, color = Mint)
            Hint("Total paid to all recipients by block ${s.height}")
            SplitBar(s)
            Metric("Original reserve", "${p.reserve.crx()} CRX")
            Metric("Network", p.chain.toString())
            Metric("Simplex votes", "${w.signers} of ${w.size}")
            Metric("Status", if (s.closed) "Plan closed" else "Plan open", if (s.closed) Mint else Amber)
            Metric("Refunded", "${s.refunded.crx()} CRX", Sky)
            Metric("Still locked", "${s.locked.crx()} CRX", Amber)
            val date = DateTimeFormatter.ofPattern("d MMM uuuu · HH:mm:ss", java.util.Locale.ENGLISH).withZone(ZoneId.systemDefault())
            Hint("Block time · ${date.format(Instant.ofEpochMilli(w.timestamp))}")
            if (!result.sample) Hint("This proves a past state. Check the plan ID, recipient and amount. An old receipt can describe an earlier payment.", Amber)
        }
        if (result.sample) PanelBox {
            Text("Try it yourself", style = MaterialTheme.typography.titleMedium)
            Hint(if (s.closed) "Two people received 7 and 4 CRX. The remaining 5 CRX went back to the sponsor."
                else "This earlier block shows the same plan before payment. All 16 CRX are still locked.")
            Action(if (s.closed) "See before payment" else "See settlement", enabled) { model.showSample(!s.closed) }
            if (result.tamperRejected) {
                Status("Changed copy rejected", Amber)
                Hint("One bit changed in the Merkle proof. Its root no longer matched the signed block. The original file is intact.")
            } else OutlinedButton(onClick = model::tamperSample, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
                Text("Change one bit & verify")
            }
            Hint("These public examples use a built-in test committee. Your wallet settings stay unchanged.")
        }
        PanelBox {
            Action("Save .cfw · ${result.bytes.size} B", enabled) {
                save.launch("centrium-${p.id.hex().take(12)}-${s.height}.cfw")
            }
            OutlinedButton(onClick = model::clearProof, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
                Text("Close result")
            }
        }
        PanelBox {
            Text("Recipients", style = MaterialTheme.typography.titleMedium)
            if (s.paid == 0) Hint("No payouts by this block.")
            for (i in bits(s.paid)) {
                CopyValue("#$i  ·  ${p.nodes[i].weight.crx()} CRX", p.nodes[i].account.hex())
            }
            CopyValue("Plan ID", p.id.hex())
            CopyValue("Block ${s.height}", w.block)
            CopyValue("Committee", w.fingerprint)
        }
        return
    }
    PanelBox {
        Status("No network or account needed", Sky)
        Text("Verify a file", style = MaterialTheme.typography.titleLarge)
        Hint("Get the fingerprint from a trusted genesis.json or confirm it directly with the network operator.")
        if (fixed != null && !canPin) {
            CopyValue("Pinned committee", fixed)
        } else {
            Field("SHA-256 fingerprint", value, { if (it.length <= 80) value = it }, 3)
            Hint(if (valid) "64 characters · valid format" else "Paste all 64 hex characters", if (valid) Mint else Muted)
        }
        Action("Choose a .cfw file", enabled && valid) {
            model.clearProof()
            open.launch(arrayOf("*/*"))
        }
        Hint("A receipt contains public plan data, validator signatures and a Merkle path. Opening it leaves your wallet unchanged.")
    }
    OutlinedButton(onClick = { model.showSample(true) }, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
        Text("Verify sample receipt")
    }
    if (view != null) PanelBox {
        Text("My plans", style = MaterialTheme.typography.titleMedium)
        if (view.selected.isNotEmpty()) {
            CopyValue("Selected plan", view.selected)
            Action("Fetch receipt", enabled && valid && (fixed == null || fixed == pin)) {
                model.fetchProof(view.selected, pin)
            }
        }
        if (canPin) {
            Hint("Pin the committee before your first plan to require proof on every plan read. The RPC still supplies balances and the current height.")
            Action("Pin for this wallet", enabled && valid && pin != fixed) { confirm = true }
        } else if (fixed == null) {
            Hint("This wallet already has unpinned plans. You can verify individual receipts here.", Amber)
        } else {
            Status("Plan proofs required")
        }
    }
    if (confirm) Confirm("Pin this committee?",
        "Check the entire fingerprint. You cannot change it in this wallet after the first plan.\n\n$pin",
        "Pin", { confirm = false }) { model.setCommittee(pin) }
}

@Composable
private fun SplitBar(s: Snapshot) {
    val p = s.plan
    val paid = p.weight(s.paid)
    Canvas(Modifier.fillMaxWidth().height(9.dp).semantics {
        contentDescription = "${paid.crx()} paid, ${s.refunded.crx()} refunded, ${s.locked.crx()} locked"
    }) {
        var x = 0f
        for ((amount, color) in listOf(paid to Mint, s.refunded to Sky, s.locked to Amber)) {
            val w = size.width * (amount.toDouble() / p.reserve).toFloat()
            if (w > 0) drawRect(color, Offset(x, 0f), Size(w, size.height))
            x += w
        }
    }
}
