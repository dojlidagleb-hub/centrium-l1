package org.centrium.frontier

import android.util.Base64
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

@Composable
internal fun AcceptPaymentSection(
    view: WalletView,
    identity: Identity,
    enabled: Boolean,
    haptics: Boolean,
    lastOrderResult: OrderImportResult?,
    lastError: String?,
    onClearLastError: () -> Unit,
    onStartBleReceive: (String) -> Unit,
    onExportCfr: (String) -> Unit,
    onCreateOrder: (orderId: String, planId: String, amount: Long, minHeight: Long, pin: String?) -> Unit,
    onPickCfwFile: (orderId: String) -> Unit,
    onVerifyCfwBytes: (orderId: String, bytes: ByteArray) -> Unit,
    onMarkFulfilled: (orderId: String) -> Unit,
    onShowQr: (QrPayload, String, String) -> Unit,
    onOpenPlans: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val s = view.snapshot
    val me = s?.plan?.let { runCatching { it.index(identity.policy.account) }.getOrNull() }
    val node = if (s != null && me != null) s.plan.nodes[me] else null
    val knownHeight = maxOf(view.height, s?.height ?: 0L)
    val tooLate = s != null && !s.closed && !canInclude(knownHeight, s.plan.deadline)

    var confirmExportCfr by remember { mutableStateOf(false) }
    var verifyOrderTarget by rememberSaveable { mutableStateOf<String?>(null) }

    // Order form state
    var showCreateOrder by rememberSaveable { mutableStateOf(false) }
    var orderIdInput by rememberSaveable { mutableStateOf("") }
    var orderPlanInput by rememberSaveable(view.selected) { mutableStateOf(view.selected) }
    var orderAmountInput by rememberSaveable(node?.weight) {
        mutableStateOf(node?.weight?.takeIf { it > 0L }?.crx() ?: "1")
    }
    var orderMinHeightInput by rememberSaveable(knownHeight) {
        mutableStateOf((knownHeight.coerceAtLeast(1L)).toString())
    }
    var orderPinInput by rememberSaveable(view.pin) { mutableStateOf(view.pin.orEmpty()) }
    var orderFormError by remember { mutableStateOf<String?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // 1. BLE Peripheral Receive Card
        if (s != null && me != null && node != null) {
            val isPaid = s.paid and bit(me) != 0
            val verifiedByCfw = isPaid && (
                view.pin != null ||
                    view.activities.any {
                        it.planId == s.plan.id.hex() &&
                            it.state == DeliveryState.PAYOUT_VERIFIED &&
                            it.verifiedByCfw1
                    }
                )
            val receiveBadge = when {
                verifiedByCfw -> DeliveryState.PAYOUT_VERIFIED.label to Signal
                isPaid -> DeliveryState.REPORTED_BY_NODE.label to Gold
                s.closed -> DeliveryState.CLOSED_WITHOUT_PAYOUT.label to InkSecondary
                s.terminal and bit(me) != 0 -> "Included · Awaiting payout" to Ice
                view.received -> "Saved on device · Awaiting settlement" to Signal
                else -> "Awaiting payment" to Ice
            }

            VaultCard(
                modifier = Modifier.testTag("accept_ble_card"),
                accentBorder = if (view.received || verifiedByCfw) Signal.copy(alpha = 0.35f) else Hairline
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Eyebrow("BLE Peripheral · Accept Payment")
                        Text(
                            text = if (me == 0) "Sponsor slot #0" else "Receive ${node.weight.crx()} CRX",
                            style = MaterialTheme.typography.titleMedium,
                            color = InkPrimary
                        )
                    }
                    StatusPill(receiveBadge.first, receiveBadge.second)
                }

                if (tooLate) {
                    ErrorStateCard(
                        guidance = mapActionableError("Too late to submit"),
                        onAction = { onOpenPlans() }
                    )
                } else if (me != 0 && s.ready && !s.closed) {
                    Hint(
                        text = if (view.received) {
                            "Saved on device. Only this exact packet can be retried; L1 settlement before block ${s.plan.deadline} governs final payout."
                        } else {
                            "Opens a single incoming slot over BLE GATT. Bluetooth never starts until you tap below."
                        },
                        color = if (view.received) Gold else InkSecondary
                    )
                    PrimaryAction(
                        text = if (view.received) "Resend receipt over BLE" else "Start receiving",
                        enabled = enabled && (view.received || !s.occupied(me)),
                        accent = if (view.received) Ice else Signal,
                        contentColor = if (view.received) Color(0xFF041426) else Color(0xFF041A15),
                        modifier = Modifier.testTag("accept_start_ble_btn")
                    ) { onStartBleReceive(view.selected) }
                } else if (me == 0) {
                    Hint("You are the sponsor (#0) for this plan. Switch to Pay offline to send funds, or create a merchant order below.")
                }

                if (me != 0 && node.weight > 0L) {
                    SecondaryAction(
                        text = "Request payment QR",
                        modifier = Modifier.testTag("accept_request_qr_btn"),
                        onClick = {
                            onShowQr(
                                QrPayload.PaymentRequest(
                                    chain = identity.chain,
                                    account = identity.policy.account.hex(),
                                    amount = node.weight,
                                    planId = view.selected,
                                    minHeight = knownHeight.coerceAtLeast(1L),
                                    label = "Frontier payment"
                                ),
                                "Payment Request QR",
                                "Share this QR with the payer to populate amount and recipient."
                            )
                        }
                    )
                }
            }

            // 2. .cfr Route Export Card
            if (me != 0 && (s.plan.sinks and bit(me) != 0)) {
                VaultCard(
                    modifier = Modifier.testTag("cfr_export_card"),
                    accentBorder = if (view.canExportCfr) Ice.copy(alpha = 0.35f) else Hairline
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Eyebrow("Settlement Route · CFR1")
                            Text("Export .cfr route", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                        }
                        StatusPill(
                            text = if (view.canExportCfr) "Ready to export" else if (s.closed) "Closed" else "Unavailable",
                            color = if (view.canExportCfr) Ice else InkSecondary
                        )
                    }
                    when {
                        s.closed -> Hint(
                            "Plan closed — .cfr route export is disabled after closure because closed snapshots zero commitment rows.",
                            InkSecondary
                        )
                        !view.canExportCfr -> Hint(
                            "Available once this plan is Ready and an incoming BLE payment path is saved on this device.",
                            InkSecondary
                        )
                        else -> {
                            Hint(
                                "Exports the binary CFR1 path via Route.encode() for manual L1 submission or relay testing.",
                                InkSecondary
                            )
                            SecondaryAction(
                                text = "Export .cfr route",
                                enabled = enabled,
                                accentBorder = Ice.copy(alpha = 0.5f),
                                textColor = Ice,
                                modifier = Modifier.testTag("export_cfr_button"),
                                onClick = { confirmExportCfr = true }
                            )
                        }
                    }
                }
            }
        } else {
            VaultCard {
                Eyebrow("BLE Receive")
                Text("No active plan selected", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                Hint("You can still create merchant orders and verify standalone .cfw receipts offline below, or prepare a plan first.")
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    SecondaryAction(
                        text = "Prepare online",
                        modifier = Modifier.weight(1f),
                        onClick = onOpenPlans
                    )
                    SecondaryAction(
                        text = "Account QR",
                        modifier = Modifier.weight(1f),
                        onClick = {
                            onShowQr(
                                QrPayload.Account(
                                    chain = identity.chain,
                                    account = identity.policy.account.hex()
                                ),
                                "Receive Account QR",
                                "Share your account address on chain #${identity.chain}."
                            )
                        }
                    )
                }
            }
        }

        // 3. Merchant Order Register & .cfw Receipt Verification
        VaultCard(modifier = Modifier.testTag("merchant_orders_card")) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Eyebrow("Merchant Checkout · Single Credit ID")
                    Text("Order register", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                }
                StatusPill("${view.orders.size} orders", Ice)
            }
            Hint("Bind an order to a plan, verify CFW1 payout proofs offline, and enforce single credit_id fulfillment across replays.")

            SecondaryAction(
                text = if (showCreateOrder) "Hide order form" else "New merchant order",
                modifier = Modifier.testTag("toggle_create_order_btn"),
                onClick = {
                    showCreateOrder = !showCreateOrder
                    orderFormError = null
                }
            )

            if (showCreateOrder) {
                Column(
                    modifier = Modifier.testTag("create_order_form"),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    VaultField(
                        label = "Order ID (letters, digits, _ -)",
                        value = orderIdInput,
                        onChange = { orderIdInput = it; orderFormError = null },
                        placeholder = "order-001",
                        modifier = Modifier.testTag("order_id_field")
                    )
                    VaultField(
                        label = "Plan ID · 64 hex",
                        value = orderPlanInput,
                        onChange = { orderPlanInput = it; orderFormError = null },
                        lines = 2,
                        modifier = Modifier.testTag("order_plan_field")
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        VaultField(
                            label = "Amount · CRX",
                            value = orderAmountInput,
                            onChange = { orderAmountInput = it; orderFormError = null },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("order_amount_field")
                        )
                        VaultField(
                            label = "Min height",
                            value = orderMinHeightInput,
                            onChange = { orderMinHeightInput = it; orderFormError = null },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("order_min_height_field")
                        )
                    }
                    if (view.pin == null) {
                        VaultField(
                            label = "Committee pin · 64 hex",
                            value = orderPinInput,
                            onChange = { orderPinInput = it; orderFormError = null },
                            lines = 2,
                            modifier = Modifier.testTag("order_pin_field")
                        )
                    }
                    orderFormError?.let { err ->
                        Hint(err, Crimson)
                    }
                    PrimaryAction(
                        text = "Create order",
                        enabled = enabled,
                        modifier = Modifier.testTag("create_order_submit_btn"),
                        onClick = {
                            val parsed = runCatching {
                                val amt = orderAmountInput.amount()
                                val minH = orderMinHeightInput.trim().toLong()
                                val pin = view.pin ?: orderPinInput.trim()
                                Triple(amt, minH, pin)
                            }
                            parsed.onSuccess { (amt, minH, pin) ->
                                orderFormError = null
                                if (haptics) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                onCreateOrder(orderIdInput, orderPlanInput, amt, minH, pin)
                                showCreateOrder = false
                                orderIdInput = ""
                            }.onFailure {
                                orderFormError = it.message ?: "Check order fields"
                            }
                        }
                    )
                }
            }
        }

        if (view.orders.isEmpty()) {
            EmptyStateCard(
                eyebrow = "Order Register",
                title = "No merchant orders yet",
                body = "Create an order above to bind an expected payment amount and prevent duplicate credit issuance."
            )
        } else {
            view.orders.forEach { order ->
                val verified = order.creditId != null
                val (pillText, pillTone) = when {
                    order.fulfilled -> "Already fulfilled" to Signal
                    verified -> DeliveryState.PAYOUT_VERIFIED.label to Signal
                    else -> "Awaiting CFW1 receipt" to Gold
                }
                VaultCard(
                    modifier = Modifier.testTag("order_card_${order.orderId}"),
                    accentBorder = if (verified) Signal.copy(alpha = 0.35f) else Hairline
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Eyebrow("Order ${order.orderId}", if (verified) Signal else Gold)
                            Text(
                                text = "${order.expectedAmount.crx()} CRX",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                fontSize = 20.sp,
                                color = InkPrimary
                            )
                        }
                        StatusPill(pillText, pillTone)
                    }
                    MetricRow("Plan", order.planId.take(12) + "…")
                    MetricRow("Min height", "${order.minHeight}")
                    order.verifiedHeight?.let { MetricRow("Verified block", "$it", Signal) }
                    order.creditId?.let { cid ->
                        MetricRow("Credit ID", cid.take(16) + "…", Signal)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        SecondaryAction(
                            text = "Payment QR",
                            modifier = Modifier
                                .weight(1f)
                                .testTag("order_qr_${order.orderId}"),
                            onClick = {
                                onShowQr(
                                    QrPayload.PaymentRequest(
                                        chain = order.chain,
                                        account = order.recipient,
                                        amount = order.expectedAmount,
                                        orderId = order.orderId,
                                        planId = order.planId,
                                        minHeight = order.minHeight,
                                        label = "Order ${order.orderId}".take(40)
                                    ),
                                    "Order ${order.orderId} QR",
                                    "Customer scans this QR to verify amount, plan, and order ID."
                                )
                            }
                        )
                        SecondaryAction(
                            text = "Verify .cfw",
                            enabled = enabled,
                            accentBorder = Ice.copy(alpha = 0.5f),
                            textColor = Ice,
                            modifier = Modifier
                                .weight(1f)
                                .testTag("order_verify_cfw_${order.orderId}"),
                            onClick = { verifyOrderTarget = order.orderId }
                        )
                    }
                    if (verified && !order.fulfilled) {
                        PrimaryAction(
                            text = "Mark fulfilled",
                            enabled = enabled,
                            modifier = Modifier.testTag("order_mark_fulfilled_${order.orderId}"),
                            onClick = {
                                if (haptics) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                onMarkFulfilled(order.orderId)
                            }
                        )
                    } else if (order.fulfilled) {
                        SecondaryAction(
                            text = "Already fulfilled",
                            enabled = false,
                            accentBorder = Signal.copy(alpha = 0.35f),
                            textColor = Signal,
                            modifier = Modifier.testTag("order_already_fulfilled_${order.orderId}"),
                            onClick = {}
                        )
                    }
                }
            }
        }
    }

    if (confirmExportCfr) {
        VaultDialog(
            title = "Export .cfr route?",
            text = "Anyone holding this .cfr file can submit it to L1 and sees the path openings for your route. Keep this file private or share only with your relay service.",
            ok = "Export .cfr",
            dismiss = { confirmExportCfr = false },
            accept = { onExportCfr(view.selected) }
        )
    }

    verifyOrderTarget?.let { targetOrderId ->
        val order = view.orders.firstOrNull { it.orderId == targetOrderId }
        if (order != null) {
            VerifyOrderProofSheet(
                order = order,
                haptics = haptics,
                lastOrderResult = lastOrderResult?.takeIf { it.order.orderId == order.orderId },
                lastError = lastError,
                onClearLastError = onClearLastError,
                onPickFile = { onPickCfwFile(order.orderId) },
                onVerifyBytes = { raw -> onVerifyCfwBytes(order.orderId, raw) },
                onMarkFulfilled = { onMarkFulfilled(order.orderId) },
                onDismiss = { verifyOrderTarget = null }
            )
        }
    }
}

@Composable
internal fun VerifyOrderProofSheet(
    order: OrderRecord,
    haptics: Boolean = true,
    lastOrderResult: OrderImportResult?,
    lastError: String?,
    onClearLastError: () -> Unit = {},
    onPickFile: () -> Unit,
    onVerifyBytes: (ByteArray) -> Unit,
    onMarkFulfilled: () -> Unit,
    onDismiss: () -> Unit
) {
    val haptic = LocalHapticFeedback.current
    var encodedProof by rememberSaveable(order.orderId) { mutableStateOf("") }
    var parseError by remember { mutableStateOf<String?>(null) }

    val dismissWithClear: () -> Unit = {
        parseError = null
        onClearLastError()
        onDismiss()
    }

    Dialog(
        onDismissRequest = dismissWithClear,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 20.dp)
                .widthIn(max = 560.dp)
                .testTag("order_proof_sheet"),
            shape = RoundedCornerShape(24.dp),
            color = Surface1,
            border = BorderStroke(1.dp, HairlineBright)
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Eyebrow("CFW1 Order Verification", Signal)
                        Text("Order ${order.orderId}", style = MaterialTheme.typography.titleLarge, color = InkPrimary)
                    }
                    TextButton(
                        onClick = dismissWithClear,
                        modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    ) {
                        Text("Close", color = InkSecondary)
                    }
                }

                MetricRow("Expected amount", "${order.expectedAmount.crx()} CRX")
                MetricRow("Plan", order.planId.take(16) + "…")
                MetricRow("Min height", "${order.minHeight}")

                if (order.creditId != null) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = SignalDim,
                        border = BorderStroke(1.dp, Signal.copy(alpha = 0.45f))
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            StatusPill(
                                text = if (lastOrderResult is OrderImportResult.Duplicate) {
                                    "Payout verified · Duplicate ignored"
                                } else {
                                    DeliveryState.PAYOUT_VERIFIED.label
                                },
                                color = Signal
                            )
                            Text(
                                text = "credit_id: ${order.creditId}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = InkPrimary
                            )
                        }
                    }
                }

                val activeError = parseError ?: lastError
                if (activeError != null) {
                    val guidance = mapActionableError(activeError)
                    ErrorStateCard(
                        guidance = guidance,
                        onAction = { action ->
                            parseError = null
                            onClearLastError()
                            if (action == UiErrorAction.OPEN_PROOF) {
                                onPickFile()
                            }
                        }
                    )
                }

                PrimaryAction(
                    text = "Choose .cfw receipt file",
                    modifier = Modifier.testTag("order_choose_cfw_file_btn"),
                    onClick = {
                        parseError = null
                        onClearLastError()
                        onPickFile()
                    }
                )

                VaultField(
                    label = "Or paste .cfw hex / base64",
                    value = encodedProof,
                    onChange = {
                        encodedProof = it
                        parseError = null
                        onClearLastError()
                    },
                    lines = 3,
                    modifier = Modifier.testTag("order_cfw_paste_field")
                )
                SecondaryAction(
                    text = "Verify pasted .cfw",
                    enabled = encodedProof.isNotBlank(),
                    modifier = Modifier.testTag("order_verify_pasted_cfw_btn"),
                    onClick = {
                        val trimmed = encodedProof.trim()
                        val decoded = runCatching {
                            val cleanHex = trimmed.removePrefix("0x")
                            if (cleanHex.matches(Regex("[0-9a-fA-F]+")) && cleanHex.length % 2 == 0) {
                                cleanHex.unhex()
                            } else {
                                Base64.decode(trimmed, Base64.DEFAULT)
                            }
                        }
                        decoded.onSuccess { bytes ->
                            parseError = null
                            onVerifyBytes(bytes)
                        }.onFailure {
                            parseError = "Invalid proof · could not decode .cfw hex or base64"
                        }
                    }
                )

                if (order.creditId != null && !order.fulfilled) {
                    PrimaryAction(
                        text = "Mark fulfilled",
                        modifier = Modifier.testTag("sheet_mark_fulfilled_btn"),
                        onClick = {
                            if (haptics) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onMarkFulfilled()
                        }
                    )
                } else if (order.fulfilled) {
                    SecondaryAction(
                        text = "Already fulfilled",
                        enabled = false,
                        textColor = Signal,
                        modifier = Modifier.testTag("sheet_already_fulfilled_btn"),
                        onClick = {}
                    )
                }
            }
        }
    }
}
