package org.centrium.frontier

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.coroutines.launch

internal fun deliveryTone(state: DeliveryState): Color = when (state) {
    DeliveryState.PAYOUT_VERIFIED -> Signal
    DeliveryState.SAVED_ON_DEVICE, DeliveryState.TRANSFERRED -> Signal
    DeliveryState.SUBMITTED, DeliveryState.INCLUDED_AWAITING_PAYOUT -> Ice
    DeliveryState.DELIVERY_UNCERTAIN, DeliveryState.REPORTED_BY_NODE -> Gold
    DeliveryState.CLOSED_WITHOUT_PAYOUT -> InkSecondary
}

internal fun formatDateBucket(timestampMs: Long?, nowMs: Long = System.currentTimeMillis()): String {
    if (timestampMs == null) return "Unknown"
    val zone = ZoneId.systemDefault()
    val date = Instant.ofEpochMilli(timestampMs).atZone(zone).toLocalDate()
    val today = Instant.ofEpochMilli(nowMs).atZone(zone).toLocalDate()
    return when (date) {
        today -> "Today"
        today.minusDays(1) -> "Yesterday"
        else -> date.format(DateTimeFormatter.ofPattern("d MMM uuuu", Locale.ENGLISH))
    }
}

internal fun formatTimestampOrUnknown(timestampMs: Long?): String {
    if (timestampMs == null) return "Unknown"
    return DateTimeFormatter.ofPattern("d MMM uuuu · HH:mm", Locale.ENGLISH)
        .withZone(ZoneId.systemDefault())
        .format(Instant.ofEpochMilli(timestampMs))
}

private val activityFilters = listOf("All", "Sent", "Received", "Offline", "Pending")

internal fun filterActivities(items: List<ActivityItem>, filterIndex: Int): List<ActivityItem> = when (filterIndex) {
    1 -> items.filter { it.direction == ActivityDirection.SENT }
    2 -> items.filter { it.direction == ActivityDirection.RECEIVED }
    3 -> items.filter { it.state.category == "offline" }
    4 -> items.filter { it.state.category == "pending" }
    else -> items
}

@Composable
internal fun ActivityTab(
    view: WalletView,
    hideBalance: Boolean,
    reduceMotion: Boolean,
    enabled: Boolean,
    onSync: () -> Unit,
    onGoPay: () -> Unit,
    onGoProof: () -> Unit,
    onExportCfr: (String) -> Unit,
    onMarkFulfilled: (String) -> Unit,
    fee: Long = 0L,
    onCancel: (HeldTransfer) -> Unit = {}
) {
    val systemReduce = isSystemReduceMotion()
    val pagerState = rememberPagerState(initialPage = 0) { activityFilters.size }
    val scope = rememberCoroutineScope()
    var selectedItem by remember { mutableStateOf<ActivityItem?>(null) }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Head(
            title = "Activity on this device",
            subtitle = "Local off-grid transfers, L1 submissions, and verified payouts"
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            activityFilters.forEachIndexed { idx, label ->
                val active = pagerState.currentPage == idx
                Box(
                    modifier = Modifier
                        .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                        .clip(CircleShape)
                        .background(if (active) SignalDim else Surface1)
                        .border(
                            1.dp,
                            if (active) Signal.copy(alpha = 0.5f) else Hairline,
                            CircleShape
                        )
                        .semantics {
                            selected = active
                            role = Role.Tab
                        }
                        .testTag("activity_filter_${label.lowercase()}")
                        .clickable {
                            scope.launch {
                                if (reduceMotion || systemReduce) pagerState.scrollToPage(idx)
                                else pagerState.animateScrollToPage(idx)
                            }
                        }
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        color = if (active) Signal else InkSecondary,
                        fontSize = 12.5.sp,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium
                    )
                }
            }
        }

        HorizontalPager(
            state = pagerState,
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.Top
        ) { pageIdx ->
            val filtered = remember(view.activities, pageIdx) { filterActivities(view.activities, pageIdx) }
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                val holds = if (pageIdx == 0 || pageIdx == 1 || pageIdx == 4) view.held else emptyList()
                val online = when (pageIdx) {
                    0, 1 -> view.online
                    4 -> view.online.filter { it.status == "Awaiting inclusion" }
                    else -> emptyList()
                }
                holds.forEach { held -> HeldCard(held, view, fee, hideBalance, enabled, onCancel) }
                online.forEach { record -> OnlineRow(record, view, hideBalance) }
                if (view.activities.isEmpty() && view.online.isEmpty() && view.held.isEmpty()) {
                    EmptyStateCard(
                        eyebrow = "Device History",
                        title = "No activity on this device",
                        body = "Open a plan, receive a Bluetooth payment, or verify an order receipt to see records here.",
                        actionLabel = "Go to Pay",
                        onAction = onGoPay,
                        modifier = Modifier.testTag("activity_empty_state")
                    )
                } else if (filtered.isEmpty() && holds.isEmpty() && online.isEmpty()) {
                    EmptyStateCard(
                        eyebrow = activityFilters[pageIdx],
                        title = "No matching activity",
                        body = "No recorded items match the ${activityFilters[pageIdx]} filter.",
                        actionLabel = "Show all",
                        onAction = {
                            scope.launch {
                                if (reduceMotion || systemReduce) pagerState.scrollToPage(0)
                                else pagerState.animateScrollToPage(0)
                            }
                        },
                        modifier = Modifier.testTag("activity_filter_empty_state")
                    )
                } else {
                    val grouped = remember(filtered) {
                        filtered.groupBy { formatDateBucket(it.timestamp) }
                    }
                    grouped.forEach { (bucket, groupItems) ->
                        Eyebrow(bucket, InkSecondary)
                        groupItems.forEach { item ->
                            ActivityRowCard(
                                item = item,
                                hideBalance = hideBalance,
                                onClick = { selectedItem = item }
                            )
                        }
                    }
                }
            }
        }
    }

    selectedItem?.let { item ->
        val matchingOrder = item.orderId?.let { oid -> view.orders.firstOrNull { it.orderId == oid } }
        ActivityDetailDialog(
            item = item,
            hideBalance = hideBalance,
            canExportCfr = view.canExportCfr && view.selected == item.planId,
            matchingOrder = matchingOrder,
            enabled = enabled,
            onSync = {
                selectedItem = null
                onSync()
            },
            onGoPay = {
                selectedItem = null
                onGoPay()
            },
            onGoProof = {
                selectedItem = null
                onGoProof()
            },
            onExportCfr = {
                selectedItem = null
                onExportCfr(item.planId)
            },
            onMarkFulfilled = { oid ->
                selectedItem = null
                onMarkFulfilled(oid)
            },
            onDismiss = { selectedItem = null }
        )
    }
}

@Composable
internal fun ActivityRowCard(
    item: ActivityItem,
    hideBalance: Boolean,
    onClick: () -> Unit
) {
    val tone = deliveryTone(item.state)
    val dirLabel = when (item.direction) {
        ActivityDirection.SENT -> "Sent"
        ActivityDirection.RECEIVED -> "Received"
        ActivityDirection.SPONSOR -> "Escrow"
    }
    val amountText = if (hideBalance) "•••••• CRX" else "${item.amount.crx()} CRX"
    val subLine = buildString {
        if (item.orderId != null) append("Order ${item.orderId}")
        else if (item.counterparty != null) append("${item.counterparty.take(8)}…${item.counterparty.takeLast(6)}")
        else append("Plan ${item.planId.take(8)}")
        append(" · ")
        append(formatTimestampOrUnknown(item.timestamp))
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .sizeIn(minHeight = 64.dp)
            .clip(RoundedCornerShape(18.dp))
            .testTag("activity_row_${item.id}")
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(18.dp),
        color = Surface1,
        border = BorderStroke(1.dp, Hairline)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(tone.copy(alpha = 0.14f))
                    .border(1.dp, tone.copy(alpha = 0.35f), RoundedCornerShape(12.dp)),
                contentAlignment = Alignment.Center
            ) {
                Canvas(Modifier.size(18.dp)) {
                    val w = size.width
                    val s = 1.9.dp.toPx()
                    when (item.direction) {
                        ActivityDirection.SENT -> {
                            drawLine(tone, Offset(w * 0.25f, w * 0.75f), Offset(w * 0.75f, w * 0.25f), s, StrokeCap.Round)
                            drawLine(tone, Offset(w * 0.35f, w * 0.25f), Offset(w * 0.75f, w * 0.25f), s, StrokeCap.Round)
                            drawLine(tone, Offset(w * 0.75f, w * 0.25f), Offset(w * 0.75f, w * 0.65f), s, StrokeCap.Round)
                        }
                        ActivityDirection.RECEIVED -> {
                            drawLine(tone, Offset(w * 0.75f, w * 0.25f), Offset(w * 0.25f, w * 0.75f), s, StrokeCap.Round)
                            drawLine(tone, Offset(w * 0.25f, w * 0.35f), Offset(w * 0.25f, w * 0.75f), s, StrokeCap.Round)
                            drawLine(tone, Offset(w * 0.25f, w * 0.75f), Offset(w * 0.65f, w * 0.75f), s, StrokeCap.Round)
                        }
                        ActivityDirection.SPONSOR -> {
                            drawCircle(tone, radius = w * 0.28f, style = Stroke(s))
                        }
                    }
                }
            }
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "$dirLabel · $amountText",
                        modifier = Modifier.weight(1f),
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        color = InkPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Text(
                    text = subLine,
                    fontSize = 11.5.sp,
                    color = InkSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                StatusPill(item.state.label, tone)
            }
        }
    }
}

@Composable
internal fun ActivityDetailDialog(
    item: ActivityItem,
    hideBalance: Boolean,
    canExportCfr: Boolean,
    matchingOrder: OrderRecord?,
    enabled: Boolean,
    onSync: () -> Unit,
    onGoPay: () -> Unit,
    onGoProof: () -> Unit,
    onExportCfr: () -> Unit,
    onMarkFulfilled: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val tone = deliveryTone(item.state)
    var confirmExportCfr by remember { mutableStateOf(false) }
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 20.dp)
                .widthIn(max = 560.dp)
                .testTag("activity_detail_sheet"),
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
                        Eyebrow("Operation Details · Chain #${item.chain}", tone)
                        Text(
                            text = if (hideBalance) "•••••• CRX" else "${item.amount.crx()} CRX",
                            style = MaterialTheme.typography.headlineMedium,
                            fontFamily = FontFamily.Monospace,
                            color = InkPrimary
                        )
                    }
                    TextButton(
                        onClick = onDismiss,
                        modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    ) {
                        Text("Close", color = InkSecondary)
                    }
                }

                StatusPill(item.state.label, tone)
                Hint(item.detail, InkPrimary)

                VaultCard(containerColor = Surface2) {
                    MetricRow("Direction", item.direction.name, InkPrimary)
                    MetricRow("Confirmation source", if (item.verifiedByCfw1) "CFW1 verified" else "RPC reported", if (item.verifiedByCfw1) Signal else Gold)
                    MetricRow("Timestamp", formatTimestampOrUnknown(item.timestamp), InkSecondary, mono = false)
                    MetricRow("Block height", item.height?.toString() ?: "Unknown")
                    MetricRow("Deadline H", item.deadline?.toString() ?: "Unknown")
                    MetricRow("Fee", item.fee?.let { "${it.crx()} CRX" } ?: "Unknown")
                    MetricRow("TX hash prefix", item.txHashPrefix ?: "Unknown")
                    item.orderId?.let { MetricRow("Order ID", it) }
                    item.creditId?.let { MetricRow("Credit ID", it.take(16) + "…", Signal) }
                    item.refundAmount?.let { MetricRow("Sponsor refund", "${it.crx()} CRX", Ice) }
                }

                HashBox("Plan ID", item.planId)
                item.counterparty?.let { HashBox("Counterparty", it) }

                when (item.state) {
                    DeliveryState.DELIVERY_UNCERTAIN -> {
                        PrimaryAction("Retry same packet", enabled = enabled, onClick = onGoPay)
                    }
                    DeliveryState.SAVED_ON_DEVICE,
                    DeliveryState.TRANSFERRED,
                    DeliveryState.SUBMITTED,
                    DeliveryState.INCLUDED_AWAITING_PAYOUT -> {
                        PrimaryAction("Sync now", enabled = enabled, onClick = onSync)
                        if (canExportCfr) {
                            SecondaryAction(
                                text = "Export .cfr route",
                                enabled = enabled,
                                modifier = Modifier.testTag("activity_export_cfr_btn"),
                                onClick = { confirmExportCfr = true }
                            )
                        }
                    }
                    DeliveryState.REPORTED_BY_NODE -> {
                        PrimaryAction("Verify receipt (CFW1)", enabled = enabled, onClick = onGoProof)
                    }
                    DeliveryState.PAYOUT_VERIFIED,
                    DeliveryState.CLOSED_WITHOUT_PAYOUT -> {
                        SecondaryAction("Verify receipt in Proof", enabled = enabled, onClick = onGoProof)
                    }
                }

                if (matchingOrder != null && matchingOrder.creditId != null && !matchingOrder.fulfilled) {
                    PrimaryAction(
                        text = "Mark order ${matchingOrder.orderId} fulfilled",
                        enabled = enabled,
                        onClick = { onMarkFulfilled(matchingOrder.orderId) }
                    )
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
            accept = onExportCfr
        )
    }
}

@Composable
internal fun SettingsTab(
    view: WalletView,
    installation: Installation,
    screen: Screen,
    enabled: Boolean,
    onEndpointCheck: (String) -> Unit,
    onSetPreferences: (reduceMotion: Boolean, haptics: Boolean, hideBalance: Boolean, deadlineAlerts: Boolean) -> Unit,
    onOpenRecoveryGuide: () -> Unit,
    onOpenProof: () -> Unit,
    onOpenLog: () -> Unit
) {
    val profile = installation.wallet.identity
    val hw = installation.hardware
    var endpoint by rememberSaveable(view.endpoint) { mutableStateOf(view.endpoint) }
    val systemReduce = isSystemReduceMotion()

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Head("Settings", "Hardware security, trusted RPC, preferences and diagnostics")

        // 1. Security & Recovery
        VaultCard(modifier = Modifier.testTag("settings_security_card")) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Eyebrow("Security & Recovery")
                    Text("Key protection matrix", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                }
                StatusPill(
                    text = attestationSummary(profile.attested),
                    color = if (profile.attested != null) Signal else Gold
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatTile("P-256 Sign", hw.p256, hwToneColor(hw.p256), Modifier.weight(1f))
                StatTile("HMAC Secret", hw.mac, hwToneColor(hw.mac), Modifier.weight(1f))
                StatTile("AES-GCM", hw.aes, hwToneColor(hw.aes), Modifier.weight(1f))
            }

            Surface(
                shape = RoundedCornerShape(14.dp),
                color = Surface2,
                border = BorderStroke(1.dp, Hairline)
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    MetricRow("Ed25519 / ML-DSA / SLH-DSA", hw.pqStorage, Gold, mono = false)
                    Hint("Post-quantum signing and recovery keys are encrypted with AES-GCM inside app-private storage, not inside StrongBox/TEE silicon.")
                }
            }

            Surface(
                shape = RoundedCornerShape(14.dp),
                color = GoldDim,
                border = BorderStroke(1.dp, Gold.copy(alpha = 0.35f)),
                modifier = Modifier.testTag("settings_device_only_badge")
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    StatusPill("Device only · No recovery phrase", Gold)
                    Text(
                        text = "Losing this phone or clearing app data may permanently remove access.",
                        color = InkPrimary,
                        fontSize = 12.5.sp,
                        lineHeight = 18.sp
                    )
                }
            }

            SecondaryAction(
                text = "Recovery readiness guide",
                accentBorder = Ice.copy(alpha = 0.5f),
                textColor = Ice,
                modifier = Modifier.testTag("settings_recovery_guide_btn"),
                onClick = onOpenRecoveryGuide
            )

            HorizontalDivider(color = Hairline)
            PreferenceToggleRow(
                title = "Hide balances",
                subtitle = "Mask CRX totals on Vault and Activity cards",
                checked = screen.hideBalance,
                tag = "settings_hide_balance_switch",
                onToggle = { onSetPreferences(screen.reduceMotion, screen.haptics, it, screen.deadlineAlerts) }
            )
            Hint(
                "App lock & background sync: Android Keystore keys stay bound to this device. WorkManager automatically submits durable off-grid paths when internet returns without requiring re-unlock.",
                InkSecondary
            )
        }

        // 2. Network & Trust
        VaultCard(modifier = Modifier.testTag("settings_network_card")) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Eyebrow("Network & Trust")
                    Text("Testnet #${profile.chain}", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                }
                StatusPill("Fee ${profile.fee.crx()} CRX", Ice)
            }
            MetricRow("Last known height", "${view.height}")
            MetricRow(
                name = "Last synced",
                value = view.lastSyncedAt?.let { formatTimestampOrUnknown(it) } ?: "Never synced",
                mono = false
            )
            VaultField("Verified RPC URL", endpoint, { endpoint = it })
            SecondaryAction(
                text = "Check & save RPC",
                enabled = enabled && endpoint.isNotBlank(),
                onClick = { onEndpointCheck(endpoint) }
            )
            HorizontalDivider(color = Hairline)
            if (view.pin != null) {
                HashBox("Pinned committee fingerprint", view.pin)
                Hint("Committee pin is locked for this wallet. All plan syncs require valid CFW1 Simplex proofs.")
            } else if (view.ids.isEmpty() && view.pending == null) {
                Hint("No committee fingerprint pinned yet. Pin a validator committee in Proof before opening or joining your first plan.", Gold)
                SecondaryAction("Pin committee in Proof", onClick = onOpenProof)
            } else {
                Hint("Wallet is operating in RPC trust mode (plans already exist). Individual .cfw receipts can still be verified offline in Proof.", Gold)
            }
        }

        // 3. Preferences
        VaultCard(modifier = Modifier.testTag("settings_preferences_card")) {
            Eyebrow("Preferences")
            PreferenceToggleRow(
                title = "Haptics",
                subtitle = "Tactile feedback on confirmations and BLE completion",
                checked = screen.haptics,
                tag = "settings_haptics_switch",
                onToggle = { onSetPreferences(screen.reduceMotion, it, screen.hideBalance, screen.deadlineAlerts) }
            )
            HorizontalDivider(color = Hairline)
            PreferenceToggleRow(
                title = "Reduce motion",
                subtitle = if (systemReduce) "System animator scale is 0 (animations disabled)"
                else "Disable radar sonar pulse, skeleton shimmer and page slide transitions",
                checked = screen.reduceMotion,
                tag = "settings_reduce_motion_switch",
                onToggle = { onSetPreferences(it, screen.haptics, screen.hideBalance, screen.deadlineAlerts) }
            )
            HorizontalDivider(color = Hairline)
            PreferenceToggleRow(
                title = "Deadline H-1 warnings",
                subtitle = "Highlight plans approaching closing block H",
                checked = screen.deadlineAlerts,
                tag = "settings_deadline_alerts_switch",
                onToggle = { onSetPreferences(screen.reduceMotion, screen.haptics, screen.hideBalance, it) }
            )
        }

        // 4. Help & Diagnostics
        VaultCard(modifier = Modifier.testTag("settings_diagnostics_card")) {
            Eyebrow("Help & Diagnostics")
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                SecondaryAction(
                    text = "Verify receipt (Proof)",
                    modifier = Modifier
                        .weight(1f)
                        .testTag("settings_open_proof_btn"),
                    onClick = onOpenProof
                )
                SecondaryAction(
                    text = "Protocol log",
                    modifier = Modifier
                        .weight(1f)
                        .testTag("settings_open_log_btn"),
                    onClick = onOpenLog
                )
            }
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = CrimsonDim,
                border = BorderStroke(1.dp, Crimson.copy(alpha = 0.35f))
            ) {
                Text(
                    text = "Warning: Never clear app data or uninstall while plans are open or off-grid paths remain unsent.",
                    modifier = Modifier.padding(12.dp),
                    color = Crimson,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
            }
            MetricRow("Version", "0.4.0-testnet", InkSecondary)
        }
    }
}

@Composable
internal fun RecoveryReadinessScreen(
    installation: Installation,
    view: WalletView,
    onExportRegistration: () -> Unit,
    onOpenProof: () -> Unit,
    onBack: () -> Unit
) {
    val profile = installation.wallet.identity
    val hw = installation.hardware

    Column(
        modifier = Modifier.testTag("recovery_readiness_screen"),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Eyebrow("Security & Backup", Gold)
                Head("Recovery readiness", "Device-only vault limitations & pre-loss checklist")
            }
            TextButton(
                onClick = onBack,
                modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)
            ) {
                Text("Back", color = Ice, fontWeight = FontWeight.SemiBold)
            }
        }

        VaultCard(accentBorder = Gold.copy(alpha = 0.4f)) {
            StatusPill("Device only · No recovery phrase", Gold)
            Hint(
                "This version does NOT support mnemonic seed phrases or cross-device private key restoration. Private keys stay bound to this device's Android Keystore and AES-GCM encrypted storage.",
                InkPrimary
            )
        }

        VaultCard {
            Eyebrow("1 · Current Key Inventory")
            MetricRow("P-256 Sign", hw.p256, hwToneColor(hw.p256))
            MetricRow("HMAC Secret", hw.mac, hwToneColor(hw.mac))
            MetricRow("AES-GCM", hw.aes, hwToneColor(hw.aes))
            MetricRow("PQ Keys (Ed25519/ML-DSA/SLH)", hw.pqStorage, Gold, mono = false)
            MetricRow("Attestation", attestationSummary(profile.attested), Ice, mono = false)
            Hint(
                "registration.hex is public-only: it shares your public keys and proof of ownership for sponsor registration, and CANNOT restore private signing keys.",
                Gold
            )
            SecondaryAction("Export public registration .hex", onClick = onExportRegistration)
        }

        VaultCard {
            Eyebrow("2 · Pre-Loss Checklist")
            CheckBadgeItem("Keep balances strictly to testnet amounts")
            CheckBadgeItem("Back up .cfr settlement routes and .cfw receipts externally")
            CheckBadgeItem("Sync before deadline block H-1 so paths reach L1")
            if (view.ids.isNotEmpty()) {
                Hint("You currently have ${view.ids.size} active/stored plan(s) on this device.", Ice)
            }
        }

        VaultCard {
            Eyebrow("3 · If Device Is Lost or Storage Corrupted")
            Hint("• Storage error / Key unavailable: keep app files intact and never reinstall over active storage before inspecting diagnostics.")
            Hint("• Verify settled credits on another device by opening Proof and importing saved .cfw receipt files against the trusted committee pin.")
            Hint("• Unclaimed collateral automatically refunds to the sponsor on L1 after plan closing block H.")
            SecondaryAction("Open offline Proof verifier", onClick = onOpenProof)
        }
    }
}

@Composable
private fun PreferenceToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    tag: String,
    onToggle: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .sizeIn(minHeight = 48.dp)
            .clickable { onToggle(!checked) },
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = InkPrimary)
            Hint(subtitle, InkSecondary)
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onToggle,
            modifier = Modifier
                .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                .testTag(tag),
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color(0xFF041A15),
                checkedTrackColor = Signal,
                uncheckedThumbColor = InkSecondary,
                uncheckedTrackColor = Surface3
            )
        )
    }
}

private fun hwToneColor(level: String): Color = when {
    level.contains("StrongBox", true) || level.contains("TEE", true) -> Signal
    level.contains("Software", true) -> Gold
    else -> Ice
}
