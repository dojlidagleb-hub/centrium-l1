package org.centrium.frontier

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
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
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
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
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.launch

private fun stamp(ms: Long) = DateTimeFormatter.ofPattern("d MMM uuuu · HH:mm", java.util.Locale.ENGLISH)
    .withZone(ZoneId.systemDefault())
    .format(Instant.ofEpochMilli(ms))

private fun String.shortId() = take(8) + "…" + takeLast(6)

private fun hwTone(level: String): Color = when {
    level.contains("StrongBox", true) || level.contains("TEE", true) -> Signal
    level.contains("Software", true) -> Gold
    else -> Ice
}

@Composable
private fun HeroVault(
    badge: String,
    badgeColor: Color,
    chainId: Long,
    availableText: String,
    lockedText: String,
    lastSyncText: String,
    hideBalance: Boolean,
    onToggleHide: () -> Unit,
    accent: Color = Signal
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("hero_vault")
            .clip(RoundedCornerShape(24.dp))
            .background(
                Brush.linearGradient(
                    listOf(Color(0xFF0A1D1B), Color(0xFF0D1524), Color(0xFF0B0F17))
                )
            )
            .border(1.dp, accent.copy(alpha = 0.28f), RoundedCornerShape(24.dp))
    ) {
        Canvas(Modifier.matchParentSize()) {
            val step = 18.dp.toPx()
            var x = step
            while (x < size.width) {
                var y = step
                while (y < size.height) {
                    drawCircle(Ice.copy(alpha = 0.06f), 1.dp.toPx(), Offset(x, y))
                    y += step
                }
                x += step
            }
            val center = Offset(size.width * 0.87f, size.height * 0.48f)
            for (i in 1..3) {
                drawCircle(
                    color = accent.copy(alpha = 0.16f / i + 0.04f),
                    radius = i * 16.dp.toPx(),
                    center = center,
                    style = Stroke(1.1.dp.toPx())
                )
            }
            drawCircle(accent.copy(alpha = 0.78f), 3.2.dp.toPx(), center)
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatusPill(badge, badgeColor)
                StatusPill("TESTNET #$chainId", Ice)
                Spacer(Modifier.weight(1f))
                Box(
                    modifier = Modifier
                        .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                        .clip(CircleShape)
                        .background(Surface2.copy(alpha = 0.85f))
                        .border(1.dp, HairlineBright, CircleShape)
                        .testTag("balance_privacy_toggle")
                        .semantics {
                            contentDescription = if (hideBalance) "Show balances" else "Hide balances"
                            role = Role.Button
                        }
                        .clickable(onClick = onToggleHide),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = if (hideBalance) "Show" else "Hide",
                        color = Ice,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Eyebrow("Available", InkSecondary)
                Text(
                    text = availableText,
                    modifier = Modifier.testTag("hero_available_balance"),
                    color = InkPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = if (availableText.length > 14) 24.sp else 32.sp,
                    lineHeight = 38.sp,
                    letterSpacing = (-0.8).sp
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatTile("Locked", lockedText, Gold, Modifier.weight(1f))
                StatTile("Sync state", lastSyncText, Ice, Modifier.weight(1.25f))
            }
        }
    }
}

@Composable
internal fun Welcome(model: WalletModel, tab: String, showSample: () -> Unit) {
    var address by rememberSaveable { mutableStateOf(LOCAL_RPC) }
    var offline by rememberSaveable { mutableStateOf(false) }
    var setup by rememberSaveable { mutableStateOf(tab != "Wallet") }

    if (tab == "Wallet") {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .background(
                    Brush.linearGradient(
                        listOf(Color(0xFF0B2421), Color(0xFF10192A), Color(0xFF0C1018))
                    )
                )
                .border(1.dp, Signal.copy(alpha = 0.34f), RoundedCornerShape(24.dp))
        ) {
            Canvas(Modifier.matchParentSize()) {
                val center = Offset(size.width * 0.88f, size.height * 0.24f)
                for (i in 1..4) {
                    drawCircle(Signal.copy(alpha = 0.11f), i * 18.dp.toPx(), center, style = Stroke(1.dp.toPx()))
                }
            }
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                StatusPill("AIRPLANE MODE READY", Signal)
                Text(
                    text = "Prove payments\nwithout signal.",
                    style = MaterialTheme.typography.headlineLarge,
                    color = InkPrimary
                )
                Hint(
                    "Inspect a signed Centrium testnet receipt locally on this phone. Zero account, Bluetooth or internet required.",
                    InkSecondary
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    StatTile("First BLE hop", "154 B", Signal, Modifier.weight(1f))
                    StatTile("Proof check", "0 Net", Ice, Modifier.weight(1f))
                    StatTile("Quorum", "BFT PQ", InkPrimary, Modifier.weight(1f))
                }
                PrimaryAction(
                    text = "Verify sample receipt",
                    modifier = Modifier.testTag("welcome_verify_sample"),
                    onClick = showSample
                )
            }
        }

        if (!setup) {
            VaultCard {
                Eyebrow("Bluetooth multi-hop cash")
                Text("Pay another phone offline", style = MaterialTheme.typography.titleLarge, color = InkPrimary)
                Hint("Lock a shared plan online, pass claims over Bluetooth LE in airplane mode, then reconnect to settle before deadline H.")
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    StepPill("1 · Lock", Signal, Modifier.weight(1f))
                    StepPill("2 · BLE Pay", Ice, Modifier.weight(1f))
                    StepPill("3 · Settle", Gold, Modifier.weight(1f))
                }
                SecondaryAction(
                    text = "Create testnet wallet",
                    modifier = Modifier.testTag("welcome_create_wallet")
                ) { setup = true }
            }
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = GoldDim,
                border = BorderStroke(1.dp, Gold.copy(alpha = 0.30f))
            ) {
                Text(
                    text = "Test network only · Use disposable keys and test CRX with no real monetary value.",
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    color = Gold,
                    fontSize = 12.sp
                )
            }
            return
        }
    } else {
        Head(
            title = if (tab == "Plans") "Prepare a payment plan" else "Pay over Bluetooth",
            subtitle = if (tab == "Plans") "Create a wallet first, then open a plan or join by QR / ID."
            else "You need a wallet and a funded plan before sending or receiving offline."
        )
    }

    VaultCard(modifier = Modifier.testTag("welcome_provision_card")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Eyebrow("Device Vault Provisioning")
                Text("Create testnet wallet", style = MaterialTheme.typography.titleLarge, color = InkPrimary)
            }
            StatusPill("P-256 + ML-DSA", Ice)
        }
        Hint("Device only · No recovery phrase. Keys stay on this phone; uninstalling or clearing app data permanently destroys access.", Gold)
        VaultField("Trusted RPC endpoint", address, { address = it })
        Hint("Setup checks network chain/fee and sends your public P-256 attestation chain to the node. Pin a committee fingerprint separately in Proof before joining your first plan.")
        PrimaryAction("Connect & create wallet", address.isNotBlank()) { model.create(address, false) }
        SecondaryAction("Create offline · local lab mode (network 1)") { offline = true }
    }
    Hint("For a local Docker/ADB node use adb reverse tcp:27700 tcp:27700. Remote nodes require HTTPS.")

    if (offline) {
        VaultDialog(
            title = "Create without server check?",
            text = "Network 1 · base fee 0.000001 CRX. This key will have no remote attestation at creation. Account registration and plan setup still require an RPC.",
            ok = "Create offline",
            dismiss = { offline = false },
            accept = { model.create(address.ifBlank { LOCAL_RPC }, true) }
        )
    }
}

@Composable
private fun StepPill(text: String, color: Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(Surface2)
            .border(1.dp, color.copy(alpha = 0.25f), RoundedCornerShape(10.dp))
            .padding(vertical = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            color = color,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            fontSize = 11.sp
        )
    }
}

@Composable
internal fun Home(
    view: WalletView,
    installation: Installation,
    hideBalance: Boolean,
    enabled: Boolean,
    model: WalletModel,
    export: () -> Unit,
    plans: () -> Unit,
    onOpenPay: () -> Unit,
    onOpenActivity: () -> Unit,
    onOpenProof: () -> Unit,
    onOpenLog: () -> Unit,
    onOpenQrDisplay: (QrPayload, String, String) -> Unit,
    onOpenQrScan: () -> Unit
) {
    val profile = installation.wallet.identity
    val f = view.funds
    var showSend by rememberSaveable { mutableStateOf(false) }

    val availableText = when {
        f == null -> "Not synced"
        hideBalance -> "•••••• CRX"
        else -> "${f.available.crx()} CRX"
    }
    val lockedText = when {
        f == null -> "Not synced"
        hideBalance -> "•••••• CRX"
        else -> "${f.locked.crx()} CRX"
    }
    val syncSummary = if (f == null && view.lastSyncedAt == null) {
        "Not synced"
    } else {
        val h = maxOf(view.height, f?.height ?: 0L)
        val t = view.lastSyncedAt?.let { stamp(it) } ?: "Height $h"
        "Blk $h · $t"
    }

    HeroVault(
        badge = when {
            f?.frozen == true -> "ACCOUNT FROZEN"
            f == null -> "WAITING FOR SPONSOR"
            else -> "AVAILABLE"
        },
        badgeColor = when {
            f?.frozen == true -> Crimson
            f == null -> Gold
            else -> Signal
        },
        chainId = profile.chain,
        availableText = availableText,
        lockedText = lockedText,
        lastSyncText = syncSummary,
        hideBalance = hideBalance,
        onToggleHide = {
            val s = model.state.value
            model.setPreferences(s.reduceMotion, s.haptics, !hideBalance, s.deadlineAlerts)
        },
        accent = if (f?.frozen == true) Crimson else Signal
    )

    if (view.storageError != null) {
        ErrorStateCard(
            guidance = mapActionableError(view.storageError),
            onAction = { onOpenLog() }
        )
    }

    if (view.pending != null) StatusPill("${view.pending} submitted · awaiting block", Gold)
    if (f?.frozen == true) StatusPill("Account frozen on L1", Crimson)

    // Quick Action Row: Send, Receive, Scan, Verify
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        QuickActionTile(
            label = "Send",
            tone = Signal,
            modifier = Modifier
                .weight(1f)
                .testTag("quick_send"),
            onClick = { if (enabled) showSend = true }
        )
        QuickActionTile(
            label = "Receive",
            tone = Ice,
            modifier = Modifier
                .weight(1f)
                .testTag("quick_receive"),
            onClick = {
                onOpenQrDisplay(
                    QrPayload.Account(
                        chain = profile.chain,
                        account = profile.policy.account.hex()
                    ),
                    "Receive Account QR",
                    "Share your testnet account ID on chain #${profile.chain} to receive plans or funding."
                )
            }
        )
        QuickActionTile(
            label = "Scan",
            tone = Ice,
            modifier = Modifier
                .weight(1f)
                .testTag("quick_scan"),
            onClick = onOpenQrScan
        )
        QuickActionTile(
            label = "Verify",
            tone = Gold,
            modifier = Modifier
                .weight(1f)
                .testTag("quick_verify"),
            onClick = onOpenProof
        )
    }

    // Registration Status Card
    VaultCard(modifier = Modifier.testTag("wallet_registration_card")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Eyebrow("Account Identity")
                Text("Registration status", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
            }
            StatusPill(
                text = if (f == null) "Waiting for sponsor" else "Registered on L1",
                color = if (f == null) Gold else Signal
            )
        }
        HashBox("My account ID", profile.policy.account.hex())
        if (f == null) {
            Hint("Share your public registration .hex with a sponsor for crx-wallet create-account --mobile-public and test CRX funding, then tap Check status.")
        } else {
            Hint("The registration .hex contains public policy and proof of ownership only — it cannot restore private keys.")
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            SecondaryAction(
                text = "Share public registration",
                enabled = enabled,
                modifier = Modifier.weight(1.2f),
                onClick = export
            )
            SecondaryAction(
                text = "Check status",
                enabled = enabled,
                accentBorder = Signal.copy(alpha = 0.45f),
                textColor = Signal,
                modifier = Modifier.weight(0.9f),
                onClick = model::sync
            )
        }
    }

    // Recent Activity Preview
    VaultCard(modifier = Modifier.testTag("wallet_recent_activity_card")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Eyebrow("Recent History")
                Text("Activity on this device", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
            }
            TextButton(
                onClick = onOpenActivity,
                modifier = Modifier
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .testTag("wallet_see_all_activity")
            ) {
                Text("See all", color = Ice, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            }
        }
        if (view.held.isNotEmpty()) {
            SecondaryAction("Review pending transfers (${view.held.size})", enabled, onClick = onOpenActivity)
        }
        if (view.activities.isEmpty() && view.online.isEmpty() && view.held.isEmpty()) {
            Hint("No activity on this device yet. Send CRX, open a plan or verify a receipt.", InkSecondary)
        } else {
            view.online.firstOrNull()?.let { OnlineRow(it, view, hideBalance) }
            view.activities.take(if (view.online.isEmpty()) 3 else 2).forEach { item ->
                ActivityRowCard(
                    item = item,
                    hideBalance = hideBalance,
                    onClick = onOpenActivity
                )
            }
        }
    }

    if (showSend) {
        SendDialog(profile, view, enabled, { showSend = false },
            { if (view.snapshot?.ready == true && !view.tooLateToSubmit) onOpenPay() else plans() },
            model::send)
    }
}

@Composable
private fun QuickActionTile(
    label: String,
    tone: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Surface(
        modifier = modifier
            .sizeIn(minWidth = 48.dp, minHeight = 56.dp)
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onClick)
            .semantics { role = Role.Button },
        shape = RoundedCornerShape(16.dp),
        color = Surface2,
        border = BorderStroke(1.dp, tone.copy(alpha = 0.28f))
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .background(tone, CircleShape)
            )
            Text(
                text = label,
                color = InkPrimary,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
internal fun Plans(
    view: WalletView,
    identity: Identity,
    screen: Screen,
    enabled: Boolean,
    model: WalletModel,
    prefillAccount: String = "",
    prefillAmount: String = "",
    onClearPrefill: () -> Unit = {},
    onShowQr: (QrPayload, String, String) -> Unit,
    onOpenQrScan: (Set<String>) -> Unit,
    exchange: () -> Unit
) {
    val systemReduce = isSystemReduceMotion()
    val reduceMotion = screen.reduceMotion || systemReduce
    val initialTab = if (prefillAccount.isNotBlank()) 2 else 0
    val pagerState = rememberPagerState(initialPage = initialTab) { 3 }
    val scope = rememberCoroutineScope()

    LaunchedEffect(prefillAccount) {
        if (prefillAccount.isNotBlank() && pagerState.currentPage != 2) {
            if (reduceMotion) pagerState.scrollToPage(2) else pagerState.animateScrollToPage(2)
        }
    }

    var id by rememberSaveable { mutableStateOf("") }
    var bind by remember { mutableStateOf(false) }

    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Head("Plans")
        }
        if (view.pin != null) StatusPill("Simplex verified", Signal)
        else StatusPill("RPC trust mode", Gold)
    }

    SegmentedControl(
        options = listOf("My Plans", "Join by QR / ID", "Create"),
        selected = pagerState.currentPage,
        tagPrefix = "plans_segment",
        onSelect = { targetPage ->
            scope.launch {
                if (reduceMotion) pagerState.scrollToPage(targetPage)
                else pagerState.animateScrollToPage(targetPage)
            }
        }
    )

    if (screen.pendingInvite != null) {
        VaultCard(
            modifier = Modifier.testTag("pending_invite_card"),
            accentBorder = Gold.copy(alpha = 0.45f),
            containerColor = GoldDim
        ) {
            StatusPill("Pending plan inclusion", Gold)
            Hint(
                screen.pendingInviteStatus ?: "Awaiting plan inclusion on L1 · retry sync",
                InkPrimary
            )
            Text(
                text = "Plan ID: ${screen.pendingInvite.planId.take(16)}…",
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                color = Gold
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                PrimaryAction(
                    text = "Retry sync",
                    enabled = enabled,
                    modifier = Modifier.weight(1f),
                    onClick = model::sync
                )
                SecondaryAction(
                    text = "Dismiss",
                    modifier = Modifier.weight(0.7f),
                    onClick = model::clearPendingInvite
                )
            }
        }
    }

    HorizontalPager(
        state = pagerState,
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top
    ) { page ->
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            when (page) {
                2 -> {
                    NewPlan(
                        identity = identity,
                        enabled = enabled && view.funds != null && view.pending == null,
                        model = model,
                        prefillAccount = prefillAccount,
                        prefillAmount = prefillAmount,
                        onClearPrefill = onClearPrefill,
                        onScanRecipient = { onOpenQrScan(setOf("account", "payment_request")) }
                    )
                    if (view.funds == null) {
                        Hint("Register and fund your account, then sync before opening a plan.", Gold)
                    }
                }
                1 -> {
                    VaultCard(modifier = Modifier.testTag("plans_join_card")) {
                        Eyebrow("Join Existing Plan")
                        Text("Join by QR or Plan ID", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                        Hint("Scan a plan invite QR from the sponsor, or paste the 64-hex Plan ID. Pin is never inside the invite and must be confirmed separately.")
                        PrimaryAction(
                            text = "Scan or paste invite QR",
                            enabled = enabled,
                            modifier = Modifier.testTag("plans_scan_invite"),
                            onClick = { onOpenQrScan(setOf("plan_invite")) }
                        )
                        HorizontalDivider(color = Hairline)
                        VaultField("Plan ID · 64 hex characters", id, { id = it }, lines = 2)
                        SecondaryAction(
                            text = "Check & save by ID",
                            enabled = enabled && id.isNotBlank()
                        ) { model.load(id) }
                    }
                }
                else -> {
                    val snap = view.snapshot
                    if (view.ids.isNotEmpty()) {
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            view.ids.forEachIndexed { i, key ->
                                val selected = key == view.selected
                                Box(
                                    modifier = Modifier
                                        .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                        .clip(CircleShape)
                                        .background(if (selected) SignalDim else Surface1)
                                        .border(
                                            1.dp,
                                            if (selected) Signal.copy(alpha = 0.5f) else Hairline,
                                            CircleShape
                                        )
                                        .testTag("plan_chip_$i")
                                        .clickable(enabled = enabled) { model.select(key) }
                                        .padding(horizontal = 14.dp, vertical = 12.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .size(6.dp)
                                                .background(if (selected) Signal else InkTertiary, CircleShape)
                                        )
                                        Text(
                                            text = "#${i + 1} · ${key.take(8)}",
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 11.5.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = if (selected) Signal else InkSecondary
                                        )
                                    }
                                }
                            }
                        }
                    }
                    if (snap == null) {
                        EmptyStateCard(
                            eyebrow = "Escrow Topology",
                            title = "No active plan selected",
                            body = "The sponsor commits a DAG of 2–12 accounts and routes. Create a plan or join an existing invite.",
                            actionLabel = "Create a plan",
                            onAction = {
                                scope.launch {
                                    if (reduceMotion) pagerState.scrollToPage(2)
                                    else pagerState.animateScrollToPage(2)
                                }
                            },
                            modifier = Modifier.testTag("plans_empty_state")
                        )
                    } else {
                        val me = snap.plan.index(identity.policy.account)
                        val knownHeight = maxOf(view.height, snap.height)
                        val tooLate = !snap.closed && !canInclude(knownHeight, snap.plan.deadline)
                        val approachingDeadline = screen.deadlineAlerts && !snap.closed && (snap.plan.deadline - knownHeight) in 2L..3L
                        val haptic = LocalHapticFeedback.current

                        PlanSummary(view, snap, me, tooLate)

                        if (tooLate) {
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("plan_too_late_banner"),
                                shape = RoundedCornerShape(16.dp),
                                color = CrimsonDim,
                                border = BorderStroke(1.dp, Crimson.copy(alpha = 0.45f))
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    StatusPill("Too late to submit", Crimson)
                                    Hint(
                                        "Current height $knownHeight is at or past H-1 (${snap.plan.deadline - 1}). Inclusion requires at least one remaining block before closing height ${snap.plan.deadline}. Check already-included paths and sync again after block ${snap.plan.deadline} for the closing snapshot.",
                                        InkPrimary
                                    )
                                }
                            }
                        } else if (approachingDeadline) {
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("plan_approaching_deadline_banner"),
                                shape = RoundedCornerShape(16.dp),
                                color = GoldDim,
                                border = BorderStroke(1.dp, Gold.copy(alpha = 0.45f))
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    StatusPill("Deadline approaching · ${snap.plan.deadline - knownHeight} blocks left", Gold)
                                    Hint(
                                        "Closing block ${snap.plan.deadline} is near (cutoff at H-1 = ${snap.plan.deadline - 1}). Sync and settle pending paths soon.",
                                        InkPrimary
                                    )
                                }
                            }
                        }

                        if (!snap.closed && snap.ready && !tooLate) {
                            PrimaryAction(
                                text = if (snap.locked == 0L) "Payment & receipt" else "Go to Bluetooth pay",
                                enabled = enabled,
                                onClick = exchange
                            )
                        }
                        if (!snap.closed && snap.book.rows[me] == null) {
                            PrimaryAction(
                                text = if (tooLate) "Too late to submit · Bind blocked" else "Bind my device key · #$me",
                                enabled = enabled && !tooLate && view.funds != null && view.pending == null,
                                accent = Ice,
                                contentColor = Color(0xFF041426),
                                modifier = Modifier.testTag("plan_bind_button")
                            ) { bind = true }
                        }
                        if (!snap.ready && !snap.closed && !tooLate) {
                            val confirmed = snap.book.rows.count { it != null }
                            Hint("Waiting for participants ($confirmed/${snap.plan.n}) to bind their keys. Tap Sync on each phone once bound.", Gold)
                        }

                        SecondaryAction(
                            text = "Invite participant QR",
                            accentBorder = Ice.copy(alpha = 0.45f),
                            textColor = Ice,
                            modifier = Modifier.testTag("plan_invite_qr_button"),
                            onClick = {
                                onShowQr(
                                    QrPayload.PlanInvite(
                                        chain = identity.chain,
                                        planId = view.selected,
                                        planHex = snap.plan.encode().hex(),
                                        sponsor = snap.plan.nodes[0].account.hex()
                                    ),
                                    "Plan Invite QR",
                                    "Participants scan this QR to import plan ${view.selected.take(12)}…. Committee pin is excluded."
                                )
                            }
                        )

                        PlanDagCanvas(snap, me)
                        VaultCard { HashBox("Plan ID", view.selected) }
                        Graph(snap, me)

                        if (bind) {
                            VaultDialog(
                                title = "Bind slot #$me?",
                                text = "Fee ${identity.fee.crx()} CRX. Your P-256 device key and outgoing HMAC commitments will be published on L1 until closure. Each presented path also pays one base fee.",
                                ok = "Sign & bind",
                                dismiss = { bind = false },
                                accept = {
                                    if (screen.haptics) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    model.bind(view.selected)
                                }
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun Plan.describeRisk(q: Liability, paid: Int = 0): String {
    val remaining = q.recipients and paid.inv()
    if (remaining == 0) return "The reserve has been distributed in full."
    val amounts = bits(remaining).joinToString(" + ") { "#$it (${nodes[it].weight.crx()})" }
    return "Max simultaneous remaining payout: $amounts = ${weight(remaining).crx()} CRX."
}

@Composable
private fun PlanSummary(view: WalletView, s: Snapshot, me: Int, tooLate: Boolean) {
    val plan = s.plan
    val confirmed = s.book.rows.count { it != null }
    val allBound = confirmed == plan.n
    val role = if (me == 0) "Sponsor · #0" else "Slot #$me · ${plan.nodes[me].weight.crx()} CRX"
    val (statusLabel, statusTone) = when {
        s.closed -> "Closed" to InkSecondary
        s.locked == 0L -> "Reserve settled" to Signal
        tooLate -> "Too late to submit" to Crimson
        s.ready && allBound -> "Ready" to Signal
        else -> "Waiting for participants ($confirmed/${plan.n})" to Gold
    }

    VaultCard(accentBorder = if (s.ready && allBound && !tooLate) Signal.copy(alpha = 0.28f) else Hairline) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            StatusPill(
                text = statusLabel,
                color = statusTone,
                modifier = Modifier.testTag("plan_status_pill")
            )
            Spacer(Modifier.weight(1f))
            view.lastSeen?.let {
                Text(
                    text = stamp(it),
                    color = InkTertiary,
                    fontSize = 10.5.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
        Text(
            text = role,
            fontSize = 23.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            color = InkPrimary
        )
        ReserveSplitBar(
            paid = plan.weight(s.paid),
            refunded = s.refunded,
            locked = s.locked,
            total = plan.reserve
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            StatTile("Initial reserve", "${plan.reserve.crx()} CRX", InkPrimary, Modifier.weight(1f))
            StatTile("Closing block", "${plan.deadline}", Gold, Modifier.weight(1f))
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            StatTile("Snapshot height", "${s.height}", Ice, Modifier.weight(1f))
            StatTile("Keys bound", "$confirmed / ${plan.n}", if (allBound) Signal else Gold, Modifier.weight(1f))
        }
        if (plan.n > 2) s.liability?.let { Hint(plan.describeRisk(it, s.paid), Ice) }
        if (s.forks != 0) {
            Hint("Fork detected at ${bits(s.forks).joinToString { "#$it" }}. Competing branches share the locked reserve.", Crimson)
        }
        if (s.paid and bit(me) != 0) {
            StatusPill("Your payout is confirmed on L1", Signal)
        } else if (s.terminal and bit(me) != 0) {
            Hint("Your path is included on L1. Payout releases at closing unless forwarded.", Ice)
        } else if (s.closed && view.received && s.edges[me] == 0) {
            Hint("Path missed the closing deadline H. No payout.", Crimson)
        }
    }
}

@Composable
private fun PlanDagCanvas(s: Snapshot, me: Int) {
    val plan = s.plan
    val depths = remember(plan.id.hex()) {
        val d = IntArray(plan.n)
        for (i in 0 until plan.n) {
            for (j in bits(plan.nodes[i].outgoing)) {
                if (d[j] < d[i] + 1) d[j] = d[i] + 1
            }
        }
        d
    }
    val maxDepth = (depths.maxOrNull() ?: 1).coerceAtLeast(1)
    val columns = remember(depths) {
        (0..maxDepth).map { depth -> (0 until plan.n).filter { depths[it] == depth } }
    }
    val dagDescription = remember(s, me) {
        val paidCount = bits(s.paid).size
        "Payment graph with ${plan.n} participants, you are slot #$me, $paidCount paid"
    }

    VaultCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Eyebrow("Route Graph")
                Text("Payment DAG", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
            }
            Text(
                text = "${plan.n} nodes",
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = InkSecondary
            )
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(190.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(Surface2)
                .border(1.dp, Hairline, RoundedCornerShape(16.dp))
                .semantics { contentDescription = dagDescription }
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val step = 16.dp.toPx()
                var gx = step
                while (gx < size.width) {
                    var gy = step
                    while (gy < size.height) {
                        drawCircle(HairlineBright.copy(alpha = 0.25f), 0.9.dp.toPx(), Offset(gx, gy))
                        gy += step
                    }
                    gx += step
                }

                val padX = 28.dp.toPx()
                val padY = 24.dp.toPx()
                val usableW = (size.width - padX * 2f).coerceAtLeast(1f)
                val usableH = (size.height - padY * 2f).coerceAtLeast(1f)

                val positions = Array(plan.n) { Offset.Zero }
                columns.forEachIndexed { colIdx, nodesInCol ->
                    val x = padX + (colIdx.toFloat() / maxDepth.toFloat()) * usableW
                    val count = nodesInCol.size.coerceAtLeast(1)
                    nodesInCol.forEachIndexed { rowIdx, nodeIdx ->
                        val y = if (count == 1) size.height / 2f
                        else padY + (rowIdx.toFloat() / (count - 1).toFloat()) * usableH
                        positions[nodeIdx] = Offset(x, y)
                    }
                }

                val nodeRadius = if (plan.n > 8) 12.dp.toPx() else 15.dp.toPx()
                for (i in 0 until plan.n) {
                    for (j in bits(plan.nodes[i].outgoing)) {
                        val start = positions[i]
                        val end = positions[j]
                        val activeEdge = s.edges[i] and bit(j) != 0
                        val edgeColor = if (activeEdge) Signal else HairlineBright
                        val strokeW = if (activeEdge) 2.4.dp.toPx() else 1.4.dp.toPx()

                        val dx = end.x - start.x
                        val ctrl1 = Offset(start.x + dx * 0.48f, start.y)
                        val ctrl2 = Offset(end.x - dx * 0.48f, end.y)
                        val path = Path().apply {
                            moveTo(start.x, start.y)
                            cubicTo(ctrl1.x, ctrl1.y, ctrl2.x, ctrl2.y, end.x, end.y)
                        }
                        drawPath(
                            path = path,
                            color = edgeColor,
                            style = Stroke(
                                width = strokeW,
                                cap = StrokeCap.Round,
                                pathEffect = if (activeEdge) null else PathEffect.dashPathEffect(floatArrayOf(8f, 8f), 0f)
                            )
                        )

                        val angle = kotlin.math.atan2((end.y - ctrl2.y).toDouble(), (end.x - ctrl2.x).toDouble()).toFloat()
                        val tip = Offset(
                            end.x - kotlin.math.cos(angle) * (nodeRadius + 2.dp.toPx()),
                            end.y - kotlin.math.sin(angle) * (nodeRadius + 2.dp.toPx())
                        )
                        val arrowLen = 6.dp.toPx()
                        val spread = 0.45f
                        drawLine(
                            edgeColor,
                            tip,
                            Offset(tip.x - kotlin.math.cos(angle - spread) * arrowLen, tip.y - kotlin.math.sin(angle - spread) * arrowLen),
                            strokeW,
                            StrokeCap.Round
                        )
                        drawLine(
                            edgeColor,
                            tip,
                            Offset(tip.x - kotlin.math.cos(angle + spread) * arrowLen, tip.y - kotlin.math.sin(angle + spread) * arrowLen),
                            strokeW,
                            StrokeCap.Round
                        )
                    }
                }

                for (i in 0 until plan.n) {
                    val center = positions[i]
                    val paid = s.paid and bit(i) != 0
                    val forwarded = s.edges[i] != 0
                    val bound = s.book.rows[i] != null
                    val strokeColor = when {
                        paid -> Signal
                        forwarded || bound -> Ice
                        else -> Gold
                    }
                    val fillColor = when {
                        paid -> SignalDim
                        forwarded -> IceDim
                        else -> Surface1
                    }
                    if (i == me) {
                        drawCircle(
                            color = Signal.copy(alpha = 0.22f),
                            radius = nodeRadius + 6.dp.toPx(),
                            center = center
                        )
                        drawCircle(
                            color = Signal,
                            radius = nodeRadius + 4.dp.toPx(),
                            center = center,
                            style = Stroke(1.2.dp.toPx())
                        )
                    }
                    drawCircle(color = fillColor, radius = nodeRadius, center = center)
                    drawCircle(
                        color = strokeColor,
                        radius = nodeRadius,
                        center = center,
                        style = Stroke(2.dp.toPx())
                    )
                    drawCircle(
                        color = strokeColor,
                        radius = if (i == 0) 3.5.dp.toPx() else 2.5.dp.toPx(),
                        center = center
                    )
                }
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            DagLegendDot("You (#$me)", Signal)
            DagLegendDot("Paid", Signal)
            DagLegendDot("Bound / Sent", Ice)
            DagLegendDot("Unbound", Gold)
        }
    }
}

@Composable
private fun DagLegendDot(label: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
        Box(Modifier.size(7.dp).background(color, CircleShape))
        Text(label, color = InkSecondary, fontSize = 11.sp)
    }
}

@Composable
private fun Graph(s: Snapshot, me: Int) {
    VaultCard {
        Eyebrow("Participants & Routes")
        s.plan.nodes.forEachIndexed { i, v ->
            if (i > 0) HorizontalDivider(color = Hairline)
            val state = when {
                s.paid and bit(i) != 0 -> "paid"
                s.edges[i] != 0 -> "forwarded"
                s.closed -> "closed"
                s.book.rows[i] == null -> "no key"
                else -> "bound"
            }
            val tone = when (state) {
                "paid" -> Signal
                "forwarded", "bound" -> Ice
                "no key" -> Gold
                else -> InkTertiary
            }
            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(if (i == me) SignalDim else Surface2)
                            .border(
                                1.dp,
                                if (i == me) Signal.copy(alpha = 0.5f) else HairlineBright,
                                RoundedCornerShape(8.dp)
                            )
                            .padding(horizontal = 8.dp, vertical = 3.dp)
                    ) {
                        Text(
                            text = if (i == me) "#$i · YOU" else "#$i",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.sp,
                            color = if (i == me) Signal else InkPrimary
                        )
                    }
                    Spacer(Modifier.width(9.dp))
                    Text(
                        text = if (i == 0) "Sponsor" else "${v.weight.crx()} CRX",
                        modifier = Modifier.weight(1f),
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.5.sp,
                        color = InkPrimary
                    )
                    StatusPill(state, tone)
                }
                Text(
                    text = v.account.hex(),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    lineHeight = 14.sp,
                    color = InkTertiary
                )
                Hint(
                    text = if (v.outgoing == 0) "Final recipient (sink)"
                    else "Permitted forward → ${bits(v.outgoing).joinToString { "#$it" }}",
                    color = InkSecondary
                )
            }
        }
    }
}

@Composable
private fun NewPlan(
    identity: Identity,
    enabled: Boolean,
    model: WalletModel,
    prefillAccount: String,
    prefillAmount: String,
    onClearPrefill: () -> Unit,
    onScanRecipient: () -> Unit
) {
    var advanced by rememberSaveable { mutableStateOf(false) }
    var target by rememberSaveable { mutableStateOf("") }
    var amount by rememberSaveable { mutableStateOf("1") }
    var blocks by rememberSaveable { mutableStateOf("7200") }
    var root by rememberSaveable { mutableStateOf("1") }
    var rows by rememberSaveable { mutableStateOf("") }
    var review by remember { mutableStateOf<Draft?>(null) }

    LaunchedEffect(prefillAccount, prefillAmount) {
        if (prefillAccount.isNotBlank()) {
            target = prefillAccount
            if (prefillAmount.isNotBlank()) amount = prefillAmount
            onClearPrefill()
        }
    }

    val result = remember(advanced, target, amount, blocks, root, rows) {
        runCatching {
            val acc = identity.policy.account
            if (advanced) {
                val parsedRows = rows.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
                if (parsedRows.isNotEmpty()) {
                    val addresses = parsedRows.mapNotNull { it.split(Regex("\\s+")).firstOrNull() }
                    if (addresses.size == parsedRows.size) {
                        QrCodec.validateParticipants(addresses, acc.hex())
                    }
                }
                Draft.graph(acc, root, rows, blocks)
            } else {
                if (target.isNotBlank()) {
                    QrCodec.validateParticipants(listOf(target), acc.hex())
                }
                Draft.direct(acc, target, amount, blocks)
            }
        }
    }

    VaultCard(modifier = Modifier.testTag("create_plan_card")) {
        Eyebrow("Plan Builder")
        SegmentedControl(
            options = listOf("Buyer → Merchant", "Advanced DAG"),
            selected = if (advanced) 1 else 0,
            tagPrefix = "create_plan_mode",
            onSelect = { advanced = it == 1 }
        )
        if (advanced) {
            Hint("You are #0 (sponsor). Enter direct targets from #0 separated by commas, then one line per participant (#1..#11): <64-hex> <CRX> <targets|->.")
            VaultField("Destinations from #0", root, { root = it }, placeholder = "1,2")
            VaultField("Accounts, CRX and destinations", rows, { rows = it }, lines = 5)
        } else {
            SecondaryAction(
                text = "Scan or paste recipient QR",
                enabled = enabled,
                accentBorder = Ice.copy(alpha = 0.5f),
                textColor = Ice,
                modifier = Modifier.testTag("create_plan_scan_recipient"),
                onClick = onScanRecipient
            )
            VaultField(
                label = "Recipient account · 64 hex",
                value = target,
                onChange = { target = it },
                lines = 2,
                modifier = Modifier.testTag("create_plan_target_field")
            )
            VaultField(
                label = "Amount · CRX",
                value = amount,
                onChange = { amount = it },
                modifier = Modifier.testTag("create_plan_amount_field")
            )
        }
        VaultField("Duration · blocks", blocks, { blocks = it })

        val draft = result.getOrNull()
        if (draft != null) {
            val fee = (1 + draft.vertices.size) * identity.fee
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatTile("Required reserve", "${draft.reserve.crx()} CRX", Signal, Modifier.weight(1f))
                StatTile("Opening fee", "${fee.crx()} CRX", Ice, Modifier.weight(1f))
            }
            if (advanced) {
                Hint(draft.plan.describeRisk(draft.plan.initial), Ice)
                val direct = draft.plan.weight(draft.vertices[0].outgoing)
                if (draft.reserve > direct) {
                    Hint("Branching beyond the first hop requires +${(draft.reserve - direct).crx()} CRX extra collateral.", Gold)
                }
            }
        } else if ((if (advanced) rows else target).isNotBlank()) {
            val errMsg = result.exceptionOrNull()?.let {
                if (it.message == "Each account must be unique" || it.message == "Duplicate participant address") {
                    "Duplicate participant address"
                } else it.display()
            } ?: "Check plan details"
            Hint(errMsg, Crimson)
        }
        Hint("Paths must reach L1 before closing block H. One open plan per sponsor at a time.")
        PrimaryAction(
            text = "Review & lock reserve",
            enabled = enabled && draft != null,
            modifier = Modifier.testTag("create_plan_submit_btn")
        ) { review = draft }
    }

    review?.let { d ->
        val haptic = LocalHapticFeedback.current
        val fee = (1 + d.vertices.size) * identity.fee
        val details = d.vertices.mapIndexed { i, v ->
            val to = bits(v.outgoing).joinToString { "#$it" }.ifBlank { "end" }
            "#$i · ${v.weight.crx()} CRX → $to\n${v.account.hex()}"
        }.joinToString("\n\n")
        val risk = if (d.plan.n > 2) d.plan.describeRisk(d.plan.initial) + "\n\n" else ""
        VaultDialog(
            title = "Lock ${d.reserve.crx()} CRX?",
            text = "Fee ${fee.crx()} CRX · Duration ${d.lifetime} blocks. The full reserve is at risk and participants/amounts are public.\n\n$risk$details",
            ok = "Sign & open",
            dismiss = { review = null },
            accept = {
                if (model.state.value.haptics) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                model.open(d)
            }
        )
    }
}

@Composable
internal fun PayTab(
    view: WalletView,
    identity: Identity,
    status: RadioStatus,
    screen: Screen,
    enabled: Boolean,
    onOpenPlans: () -> Unit,
    onStopRadio: () -> Unit,
    onExchange: (String, Int?) -> Unit,
    onExportCfr: (String) -> Unit,
    onCreateOrder: (orderId: String, planId: String, amount: Long, minHeight: Long, pin: String?) -> Unit,
    onPickCfwFile: (orderId: String) -> Unit,
    onVerifyCfwBytes: (orderId: String, bytes: ByteArray) -> Unit,
    onMarkFulfilled: (orderId: String) -> Unit,
    onClearLastError: () -> Unit,
    onShowQr: (QrPayload, String, String) -> Unit
) {
    val systemReduce = isSystemReduceMotion()
    val reduceMotion = screen.reduceMotion || systemReduce
    val pagerState = rememberPagerState(initialPage = 0) { 2 }
    val scope = rememberCoroutineScope()

    Head("Pay", "Offline Bluetooth payments & merchant checkout")
    SegmentedControl(
        options = listOf("Pay offline", "Accept payment"),
        selected = pagerState.currentPage,
        tagPrefix = "pay_mode",
        onSelect = { target ->
            scope.launch {
                if (reduceMotion) pagerState.scrollToPage(target)
                else pagerState.animateScrollToPage(target)
            }
        }
    )

    HorizontalPager(
        state = pagerState,
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top
    ) { page ->
        if (page == 0) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("pay_offline_section"),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                ExchangePage(
                    view = view,
                    identity = identity,
                    status = status,
                    reduceMotion = reduceMotion,
                    haptics = screen.haptics,
                    deadlineAlerts = screen.deadlineAlerts,
                    enabled = enabled,
                    plans = onOpenPlans,
                    stop = onStopRadio,
                    exchange = onExchange
                )
            }
        } else {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("accept_payment_section"),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                AcceptPaymentSection(
                    view = view,
                    identity = identity,
                    enabled = enabled,
                    haptics = screen.haptics,
                    lastOrderResult = screen.lastOrderResult,
                    lastError = screen.lastError,
                    onClearLastError = onClearLastError,
                    onStartBleReceive = { id -> onExchange(id, null) },
                    onExportCfr = onExportCfr,
                    onCreateOrder = onCreateOrder,
                    onPickCfwFile = onPickCfwFile,
                    onVerifyCfwBytes = onVerifyCfwBytes,
                    onMarkFulfilled = onMarkFulfilled,
                    onShowQr = onShowQr,
                    onOpenPlans = onOpenPlans
                )
            }
        }
    }
}

@Composable
internal fun ExchangePage(
    view: WalletView,
    identity: Identity,
    status: RadioStatus,
    reduceMotion: Boolean,
    haptics: Boolean = true,
    deadlineAlerts: Boolean = true,
    enabled: Boolean,
    plans: () -> Unit,
    stop: () -> Unit,
    exchange: (String, Int?) -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val s = view.snapshot
    if (s == null) {
        EmptyStateCard(
            eyebrow = "Plan Required",
            title = "Prepare online first",
            body = "Bind your key, wait for every participant to bind, then sync a snapshot before paying offline.",
            actionLabel = "Prepare online",
            onAction = plans,
            modifier = Modifier.testTag("pay_no_plan_empty")
        )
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
    val tooLate = !s.closed && !canInclude(knownHeight, s.plan.deadline)
    val approachingDeadline = deadlineAlerts && !s.closed && (s.plan.deadline - knownHeight) in 2L..3L
    val valid = s.ready && !tooLate
    val isPaid = s.paid and bit(me) != 0
    val verifiedByCfw = isPaid && (
        view.pin != null ||
            view.activities.any {
                it.planId == s.plan.id.hex() &&
                    it.state == DeliveryState.PAYOUT_VERIFIED &&
                    it.verifiedByCfw1
            }
        )
    val included = s.terminal and bit(me) != 0
    val (stage, stageTone) = when {
        verifiedByCfw -> DeliveryState.PAYOUT_VERIFIED.label to Signal
        isPaid -> DeliveryState.REPORTED_BY_NODE.label to Gold
        s.closed -> DeliveryState.CLOSED_WITHOUT_PAYOUT.label to InkSecondary
        view.receipt -> "${DeliveryState.TRANSFERRED.label} · Awaiting network" to Signal
        view.sentTo != null -> DeliveryState.DELIVERY_UNCERTAIN.label to Gold
        included -> DeliveryState.INCLUDED_AWAITING_PAYOUT.label to Ice
        view.received -> "${DeliveryState.SAVED_ON_DEVICE.label} · Awaiting network" to Signal
        tooLate -> "Too late to submit" to Crimson
        !s.ready -> "Waiting for participants" to Gold
        else -> "Ready offline" to Signal
    }

    BleRadarHero(
        planShort = "${view.selected.shortId()} / #$me",
        amountLabel = if (me == 0) "Sponsor" else "${node.weight.crx()} CRX",
        stage = stage,
        stageTone = stageTone,
        radio = status,
        reduceMotion = reduceMotion,
        onStop = stop
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        StatTile("Last known height", "$knownHeight", Ice, Modifier.weight(1f))
        StatTile("Include before H", "${s.plan.deadline}", Gold, Modifier.weight(1f))
    }

    when {
        verifiedByCfw -> Hint("Payout verified (${node.weight.crx()} CRX). Repeated receipts cannot trigger a second payout.", Signal)
        isPaid -> Hint("Reported by node (${node.weight.crx()} CRX). Verify a CFW1 receipt in Proof for cryptographic certainty.", Gold)
        s.closed -> Hint("Plan closed. Receiving and submission have ended.", InkSecondary)
        s.locked == 0L -> Hint("Funds fully distributed. Inspect Plans for final accounting.", InkSecondary)
        tooLate -> ErrorStateCard(
            guidance = mapActionableError("Too late to submit"),
            onAction = { plans() }
        )
        approachingDeadline -> {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("pay_approaching_deadline_banner"),
                shape = RoundedCornerShape(16.dp),
                color = GoldDim,
                border = BorderStroke(1.dp, Gold.copy(alpha = 0.45f))
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    StatusPill("Deadline approaching · ${s.plan.deadline - knownHeight} blocks left", Gold)
                    Hint(
                        "Closing block ${s.plan.deadline} is near (cutoff at H-1 = ${s.plan.deadline - 1}). Ensure paths sync before block ${s.plan.deadline - 1}.",
                        InkPrimary
                    )
                }
            }
        }
        else -> Hint(
            "Offline devices cannot verify current chain tip. An ACK proves local durable storage; L1 finality before block H governs payout.",
            Gold
        )
    }

    if (!valid) {
        PrimaryAction("Prepare online", enabled, onClick = plans)
        return
    }

    if (targets.isNotEmpty()) {
        VaultCard {
            Eyebrow("BLE Central")
            Text(
                text = if (me == 0) "Pay recipient" else "Forward claim",
                style = MaterialTheme.typography.titleMedium,
                color = InkPrimary
            )
            if (me != 0) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = GoldDim,
                    border = BorderStroke(1.dp, Gold.copy(alpha = 0.35f))
                ) {
                    Text(
                        text = "Intermediate participant notice: forwarding this claim relinquishes your own ${node.weight.crx()} CRX payout in this plan.",
                        modifier = Modifier.padding(10.dp),
                        color = Gold,
                        fontSize = 12.sp
                    )
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (to in targets) {
                    val v = s.plan.nodes[to]
                    val allowed = if (view.sentTo == null) !s.occupied(to) else view.sentTo == to
                    val isSelected = selected == to
                    val tag = when {
                        view.sentTo == to && view.receipt -> "Transferred"
                        view.sentTo == to -> "Delivery uncertain"
                        s.occupied(to) -> "Occupied"
                        else -> "Open"
                    }
                    val tagTone = when (tag) {
                        "Transferred" -> Signal
                        "Delivery uncertain" -> Gold
                        "Occupied" -> InkTertiary
                        else -> Ice
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .sizeIn(minHeight = 56.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(if (isSelected) SignalDim else Surface2)
                            .border(
                                width = if (isSelected) 1.5.dp else 1.dp,
                                color = if (isSelected) Signal else Hairline,
                                shape = RoundedCornerShape(14.dp)
                            )
                            .testTag("pay_target_row_$to")
                            .clickable(enabled = enabled && allowed) { selected = to }
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (isSelected) Signal else Surface3),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "#$to",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.sp,
                                color = if (isSelected) Color(0xFF041A15) else InkPrimary
                            )
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${v.weight.crx()} CRX",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp,
                                color = InkPrimary
                            )
                            Text(
                                text = v.account.hex().shortId(),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = if (allowed) Ice else InkTertiary
                            )
                        }
                        StatusPill(tag, tagTone)
                    }
                }
            }
            if (me != 0 && !view.received) {
                Hint("Receive an incoming payment before forwarding a claim.")
            }
            if (view.sentTo != null && !view.receipt) {
                Hint("Delivery uncertain. You may retry only with the same locked recipient.", Gold)
            }
            if (!view.receipt && selected in targets) {
                val dest = s.plan.nodes[selected]
                PrimaryAction(
                    text = if (view.sentTo == null) "Send ${dest.weight.crx()} CRX" else "Retry same packet",
                    enabled = enabled && (me == 0 || view.received) && (view.sentTo != null || !s.occupied(selected)),
                    modifier = Modifier.testTag("pay_send_btn")
                ) { ask = true }

                if (ask) {
                    VaultDialog(
                        title = "Send ${dest.weight.crx()} CRX?",
                        text = "Recipient #$selected\n${dest.account.hex()}\n\nOnce saved to the outbox, destination #$selected is final even if Bluetooth drops." +
                            (if (me != 0) " Forwarding relinquishes your own ${node.weight.crx()} CRX payout in this plan." else "") +
                            " Each included submission costs ${identity.fee.crx()} CRX.",
                        ok = "Start scanning",
                        dismiss = { ask = false },
                        accept = {
                            if (haptics) haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            exchange(view.selected, selected)
                        }
                    )
                }
            }
        }
    } else {
        VaultCard {
            Eyebrow("Final Recipient")
            Text("Sink slot #$me", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
            Hint("Switch to Accept payment above to receive incoming BLE claims, export a .cfr route, or verify .cfw order receipts.")
        }
    }

    if (s.locked > 0) {
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = Surface1,
            border = BorderStroke(1.dp, Hairline)
        ) {
            Text(
                text = "When connectivity returns, WorkManager submits saved paths automatically (${identity.fee.crx()} CRX base fee per included submission). Tap Sync manually if deadline H is near.",
                modifier = Modifier.padding(14.dp),
                color = InkSecondary,
                fontSize = 12.sp,
                lineHeight = 17.sp
            )
        }
    }
}

@Composable
private fun BleRadarHero(
    planShort: String,
    amountLabel: String,
    stage: String,
    stageTone: Color,
    radio: RadioStatus,
    reduceMotion: Boolean,
    onStop: () -> Unit
) {
    val phase = if (radio.running && !reduceMotion) {
        val inf = rememberInfiniteTransition(label = "bleRadar")
        inf.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(2100, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "sonar"
        ).value
    } else 0f

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("ble_radar_hero")
            .clip(RoundedCornerShape(24.dp))
            .background(
                Brush.linearGradient(
                    if (radio.running) listOf(Color(0xFF0B2B26), Color(0xFF0F1D2E), Color(0xFF0A0F18))
                    else listOf(Color(0xFF0D1821), Color(0xFF0F1520), Color(0xFF0A0D13))
                )
            )
            .border(
                1.dp,
                if (radio.running) Signal.copy(alpha = 0.45f) else HairlineBright,
                RoundedCornerShape(24.dp)
            )
    ) {
        Canvas(Modifier.matchParentSize()) {
            val center = Offset(size.width * 0.85f, size.height * 0.48f)
            if (radio.running && !reduceMotion) {
                for (i in 0..2) {
                    val p = (phase + i / 3f) % 1f
                    val radius = 14.dp.toPx() + p * 68.dp.toPx()
                    drawCircle(
                        color = Signal.copy(alpha = (1f - p) * 0.45f),
                        radius = radius,
                        center = center,
                        style = Stroke(1.6.dp.toPx())
                    )
                }
                drawCircle(Signal, 4.5.dp.toPx(), center)
            } else {
                for (i in 1..3) {
                    drawCircle(
                        color = if (radio.running) Signal.copy(alpha = 0.28f) else Ice.copy(alpha = 0.14f),
                        radius = i * 17.dp.toPx(),
                        center = center,
                        style = Stroke(1.dp.toPx())
                    )
                }
                drawCircle(
                    if (radio.running) Signal else Ice.copy(alpha = 0.65f),
                    3.5.dp.toPx(),
                    center
                )
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                StatusPill(
                    text = if (radio.running) "BLE ACTIVE" else stage,
                    color = if (radio.running) Signal else stageTone,
                    modifier = Modifier.testTag("ble_radar_status_pill")
                )
                Spacer(Modifier.weight(1f))
                Text(
                    text = planShort,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = InkSecondary
                )
            }
            Text(
                text = amountLabel,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 30.sp,
                color = InkPrimary
            )
            Text(
                text = radio.text,
                fontSize = 13.sp,
                color = if (radio.running) Signal else InkSecondary
            )
            if (radio.running) {
                PrimaryAction(
                    text = "Stop BLE session",
                    accent = Crimson,
                    contentColor = InkPrimary,
                    onClick = onStop
                )
            }
        }
    }
}
