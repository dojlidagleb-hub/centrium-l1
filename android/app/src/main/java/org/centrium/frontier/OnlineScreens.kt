package org.centrium.frontier

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

@Composable
internal fun SendDialog(
    identity: Identity, view: WalletView, enabled: Boolean, onDismiss: () -> Unit,
    onOffline: () -> Unit, onSend: (String, Long) -> Unit
) {
    var address by rememberSaveable { mutableStateOf("") }
    var amount by rememberSaveable { mutableStateOf("") }
    var review by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }
    var qrError by remember { mutableStateOf<String?>(null) }
    val funds = view.funds
    val fee = identity.fee
    val max = ((funds?.available ?: 0) - fee).coerceAtLeast(0)
    val to = remember(address) { runCatching { address.unhex(32).hex() }.getOrNull() }
    val value = remember(amount) { runCatching { amount.onlineAmount() }.getOrNull() }
    val error = when {
        view.pending != null -> "Sync the previous transaction first."
        funds == null -> "Check registration and sync your balance first."
        funds.frozen -> "Account frozen on L1."
        max == 0L -> "Insufficient balance for the fee."
        address.isNotEmpty() && to == null -> "Enter a 64-character account ID."
        to == identity.policy.account.hex() -> "Choose a different recipient."
        amount.isNotEmpty() && value == null -> "Use a positive amount with up to nine decimal places."
        value != null && value > max -> "Insufficient balance including the fee."
        else -> qrError
    }
    if (scanning) {
        QrScannerSheet(expectedChain = identity.chain, title = "Scan recipient",
            allowedTypes = setOf("account", "payment_request"),
            onApply = { payload ->
                address = ""
                amount = ""
                qrError = null
                when (payload) {
                    is QrPayload.Account -> address = payload.account
                    is QrPayload.PaymentRequest -> if (payload.planId != null || payload.orderId != null || payload.minHeight != null) {
                        qrError = "Use Pay for Frontier orders. A direct transfer cannot settle an offline order."
                    } else {
                        address = payload.account
                        amount = payload.amount.crx()
                    }
                    is QrPayload.PlanInvite -> qrError = "Open this invitation in Plans."
                }
                scanning = false
            }, onDismiss = { scanning = false })
        return
    }
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        VaultCard(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 24.dp)
            .verticalScroll(rememberScrollState()).testTag("online_send")) {
            Eyebrow("CENTRIUM L1 · TESTNET #${identity.chain}", Ice)
            Text(if (review) "Review transfer" else "Send CRX", style = MaterialTheme.typography.titleLarge, color = InkPrimary)
            if (!review) {
                VaultField("Recipient account", address, { address = it; qrError = null }, Modifier.testTag("send_to"), lines = 2)
                SecondaryAction("Scan recipient QR", enabled) { scanning = true }
                VaultField("Amount in CRX", amount, { amount = it }, Modifier.testTag("send_amount"))
                SecondaryAction("Max after fee", enabled && max > 0) { amount = max.crx() }
            } else if (to != null && value != null) {
                HashBox("Recipient", to)
                Text("${value.crx()} CRX", color = InkPrimary, style = MaterialTheme.typography.headlineSmall)
                if (value <= max) Hint("Total debit · ${(value + fee).crx()} CRX")
                Hint("Large transfers to new recipients may be held. Check Activity for the release block and cancellation window.", Gold)
                Hint("Confirm the full address. Instant transfers cannot be cancelled.")
            }
            Hint("Network fee · ${fee.crx()} CRX")
            if (error != null) Hint(error, Crimson)
            PrimaryAction(if (review) "Confirm transfer" else "Review transfer",
                enabled && error == null && to != null && value != null,
                modifier = Modifier.testTag("send_next")) {
                if (review) {
                    onDismiss()
                    onSend(requireNotNull(to), requireNotNull(value))
                } else review = true
            }
            if (!review) SecondaryAction("Prepare offline payment", enabled) {
                onDismiss()
                onOffline()
            }
            SecondaryAction(if (review) "Edit" else "Close") { if (review) review = false else onDismiss() }
        }
    }
}

@Composable
internal fun HeldCard(held: HeldTransfer, view: WalletView, fee: Long, hidden: Boolean,
                      enabled: Boolean, onCancel: (HeldTransfer) -> Unit) {
    var confirm by remember(held.id) { mutableStateOf(false) }
    val inTime = canInclude(view.height, held.release)
    VaultCard {
        Eyebrow("Pending transfer · RPC", Gold)
        Text(if (hidden) "•••••• CRX" else "${held.amount.crx()} CRX", color = InkPrimary)
        HashBox("To", held.to)
        Hint("Release at block ${held.release} · Last known block ${view.height}")
        if (!inTime) Hint("Too late to cancel. Sync to check the outcome.", Gold)
        else SecondaryAction("Cancel transfer", enabled && view.pending == null,
            modifier = Modifier.testTag("cancel_transfer")) { confirm = true }
    }
    if (confirm && inTime && enabled && view.pending == null) VaultDialog(
        title = "Cancel pending transfer?",
        text = "Return ${held.amount.crx()} CRX from the hold for ${held.to}?\n\nPending ID · ${held.id}\nFee · ${fee.crx()} CRX\nCancellation must enter a block before ${held.release}.",
        ok = "Confirm cancellation", destructive = true,
        dismiss = { confirm = false }, accept = { confirm = false; onCancel(held) }
    )
}

@Composable
internal fun OnlineRow(record: OnlineRecord, view: WalletView, hidden: Boolean) {
    var details by remember(record.hash) { mutableStateOf(false) }
    val pendingId = remember(record.hash) { record.pendingId }
    val cancelled = record.cancelId == null && view.online.any { it.cancelId == pendingId && it.height != null }
    val held = record.cancelId == null && view.held.any { it.id == pendingId }
    val status = when {
        cancelled -> "Cancelled"
        held -> "On hold"
        else -> record.status
    }
    VaultCard {
        Eyebrow(if (record.cancelId == null) "L1 transfer" else "L1 cancellation", Ice)
        Text(if (hidden) "•••••• CRX" else "${record.amount.crx()} CRX", color = InkPrimary)
        Hint("$status · ${formatTimestampOrUnknown(record.created)}")
        if (details) {
            HashBox("Recipient", record.to)
            HashBox("Transaction hash", record.hash)
            Hint("Signed fee · ${record.fee.crx()} CRX")
            record.height?.let { Hint("RPC reports inclusion at block $it. Inclusion alone does not prove recipient credit.") }
        }
        SecondaryAction(if (details) "Hide details" else "Transaction details") { details = !details }
    }
}
