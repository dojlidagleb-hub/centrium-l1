package org.centrium.frontier

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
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
import kotlinx.coroutines.flow.update

class MainActivity : ComponentActivity() {
    private val model: WalletModel by viewModels()
    private var startedOnce = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val bars = SystemBarStyle.dark(0xFF07090D.toInt())
        enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
        setContent { Centrium(model) }
    }

    override fun onStart() {
        super.onStart()
        if (startedOnce) {
            Installation.changes.update { it + 1 }
        }
        startedOnce = true
    }

    override fun onStop() {
        if (!isChangingConfigurations) model.radio.stop()
        super.onStop()
    }
}

internal enum class Page(val label: String, val tag: String) {
    HOME("Wallet", "nav_wallet"),
    ACTIVITY("Activity", "nav_activity"),
    RADIO("Pay", "nav_pay"),
    PLAN("Plans", "nav_plans"),
    SETTINGS("Settings", "nav_settings")
}

internal enum class SubPage {
    NONE, PROOF, LOG, RECOVERY_GUIDE
}

@Composable
internal fun Centrium(model: WalletModel) = CentriumTheme {
    val screen by model.state.collectAsState()
    val radio by model.radio.status.collectAsState()
    val systemReduce = isSystemReduceMotion()
    val effectiveReduceMotion = screen.reduceMotion || systemReduce
    val haptic = LocalHapticFeedback.current
    var lastHapticCreditId by rememberSaveable { mutableStateOf<String?>(null) }

    LaunchedEffect(screen.lastOrderResult, screen.haptics) {
        val accepted = screen.lastOrderResult as? OrderImportResult.Accepted
        val cid = accepted?.order?.creditId
        if (accepted != null && accepted.firstCredit && cid != null && cid != lastHapticCreditId) {
            lastHapticCreditId = cid
            if (screen.haptics) {
                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            }
        }
    }

    var page by rememberSaveable { mutableStateOf(Page.HOME) }
    var subPage by rememberSaveable { mutableStateOf(SubPage.NONE) }
    val wallet = screen.installation?.wallet

    var prefillAccount by rememberSaveable { mutableStateOf("") }
    var prefillAmount by rememberSaveable { mutableStateOf("") }
    var qrDisplay by remember { mutableStateOf<Triple<QrPayload, String, String>?>(null) }
    var qrScanAllowed by remember { mutableStateOf<Set<String>?>(null) }
    var pendingCfrPlanId by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingOrderIdForCfw by rememberSaveable { mutableStateOf<String?>(null) }

    BackHandler(enabled = subPage != SubPage.NONE || page != Page.HOME) {
        when {
            subPage == SubPage.PROOF && screen.proof != null -> model.clearProof()
            subPage != SubPage.NONE -> subPage = SubPage.NONE
            else -> page = Page.HOME
        }
    }

    val exportReg = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) {
        if (it != null) model.export(it, false)
    }
    val exportLog = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) {
        if (it != null) model.export(it, true)
    }
    val exportCfr = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val planId = pendingCfrPlanId
        pendingCfrPlanId = null
        if (uri != null && planId != null) model.exportRouteCfr(planId, uri)
    }
    val pickCfwOrder = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val orderId = pendingOrderIdForCfw
        pendingOrderIdForCfw = null
        if (uri != null && orderId != null) model.verifyOrderProof(orderId, uri)
    }

    val app = LocalContext.current
    var intended by rememberSaveable { mutableIntStateOf(-1) }
    var selected by rememberSaveable { mutableStateOf("") }
    val permissions = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        if (Radio.granted(app) && selected.isNotBlank()) model.exchange(selected, intended.takeIf { i -> i >= 0 })
        else model.denied()
    }
    val exchange: (String, Int?) -> Unit = { id, target ->
        if (Radio.granted(app)) model.exchange(id, target) else {
            selected = id
            intended = target ?: -1
            permissions.launch(Radio.permissions)
        }
    }

    val handleErrorAction: (UiErrorAction) -> Unit = { action ->
        when (action) {
            UiErrorAction.PASTE_QR -> {
                qrScanAllowed = setOf("account", "payment_request", "plan_invite")
            }
            UiErrorAction.GRANT_BLUETOOTH -> {
                subPage = SubPage.NONE
                page = Page.RADIO
            }
            UiErrorAction.CHECK_RPC -> {
                subPage = SubPage.NONE
                page = Page.SETTINGS
            }
            UiErrorAction.RETRY_SYNC -> {
                if (wallet != null) model.sync()
            }
            UiErrorAction.OPEN_PROOF -> {
                subPage = SubPage.PROOF
            }
            UiErrorAction.OPEN_PAY -> {
                subPage = SubPage.NONE
                page = Page.RADIO
            }
            UiErrorAction.OPEN_ACTIVITY -> {
                subPage = SubPage.NONE
                page = Page.ACTIVITY
            }
            UiErrorAction.OPEN_PLANS -> {
                subPage = SubPage.NONE
                page = Page.PLAN
            }
            UiErrorAction.OPEN_LOG -> {
                subPage = SubPage.LOG
            }
            UiErrorAction.OPEN_RECOVERY -> {
                subPage = SubPage.RECOVERY_GUIDE
            }
            UiErrorAction.DISMISS -> model.dismiss()
        }
    }

    Scaffold(
        modifier = Modifier.imePadding(),
        containerColor = VoidBg,
        topBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(VoidBg)
                    .statusBarsPadding()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .border(1.dp, HairlineBright, RoundedCornerShape(10.dp))
                    ) {
                        Image(
                            painter = painterResource(R.drawable.ic_frontier),
                            contentDescription = "Centrium Frontier",
                            modifier = Modifier.fillMaxSize()
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Centrium",
                            fontWeight = FontWeight.Bold,
                            fontSize = 18.sp,
                            letterSpacing = (-0.4).sp,
                            color = InkPrimary
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(5.dp)
                                    .background(if (radio.running) Signal else Ice, CircleShape)
                            )
                            Text(
                                text = "FRONTIER · TESTNET" + (wallet?.let { " · #${it.identity.chain}" } ?: ""),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = Ice,
                                letterSpacing = 0.8.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Box(
                            modifier = Modifier
                                .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                .clip(CircleShape)
                                .background(if (subPage == SubPage.PROOF) SignalDim else Surface2)
                                .border(
                                    1.dp,
                                    if (subPage == SubPage.PROOF) Signal.copy(alpha = 0.5f) else HairlineBright,
                                    CircleShape
                                )
                                .testTag("topbar_proof")
                                .semantics { role = Role.Button }
                                .clickable {
                                    subPage = if (subPage == SubPage.PROOF) SubPage.NONE else SubPage.PROOF
                                }
                                .padding(horizontal = 12.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Proof",
                                color = if (subPage == SubPage.PROOF) Signal else Ice,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        if (wallet != null) {
                            val canSync = screen.busy == null && !radio.running
                            Row(
                                modifier = Modifier
                                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                    .clip(CircleShape)
                                    .background(Surface2)
                                    .border(1.dp, if (canSync) HairlineBright else Hairline, CircleShape)
                                    .testTag("topbar_sync")
                                    .semantics { role = Role.Button }
                                    .clickable(enabled = canSync, onClick = model::sync)
                                    .padding(horizontal = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                SyncGlyph(if (canSync) Signal else InkTertiary)
                                Text(
                                    text = "Sync",
                                    color = if (canSync) InkPrimary else InkTertiary,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                }
                HorizontalDivider(thickness = 1.dp, color = Hairline)
                if (screen.busy != null) {
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(2.dp),
                        color = Signal,
                        trackColor = Surface2
                    )
                }
                if (screen.busy != null || (screen.notice.isNotEmpty() && !screen.error)) {
                    BannerNotice(
                        text = screen.busy ?: screen.notice,
                        isError = false,
                        isBusy = screen.busy != null,
                        onDismiss = model::dismiss
                    )
                }
            }
        },
        bottomBar = {
            CentriumBottomBar(
                current = if (subPage == SubPage.NONE) page else null,
                radioActive = radio.running,
                reduceMotion = effectiveReduceMotion,
                onSelect = { target ->
                    subPage = SubPage.NONE
                    page = target
                }
            )
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentAlignment = Alignment.TopCenter
        ) {
            val width = Modifier
                .widthIn(max = 640.dp)
                .fillMaxSize()
                .padding(horizontal = 16.dp)

            val navKey = if (subPage != SubPage.NONE) "sub:${subPage.name}" else "tab:${page.name}"

            AnimatedContent(
                targetState = navKey,
                transitionSpec = {
                    val spec = if (effectiveReduceMotion) {
                        snap<Float>()
                    } else {
                        tween<Float>(210, easing = FastOutSlowInEasing)
                    }
                    fadeIn(spec) togetherWith fadeOut(spec)
                },
                label = "screenTransition"
            ) { targetKey ->
                if (targetKey == "sub:${SubPage.LOG.name}") {
                    ProtocolInspector(
                        modifier = width,
                        enabled = screen.busy == null,
                        onBack = { subPage = SubPage.NONE },
                        export = { exportLog.launch("centrium-inspector.txt") }
                    )
                } else {
                    val scroll = rememberScrollState()
                    LaunchedEffect(targetKey, screen.proof?.witness?.block) {
                        if (targetKey == "sub:${SubPage.PROOF.name}") scroll.scrollTo(0)
                    }
                    Column(
                        modifier = width
                            .verticalScroll(scroll)
                            .padding(top = 14.dp, bottom = 34.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        if (screen.error && screen.notice.isNotEmpty()) {
                            ActionableErrorBanner(
                                rawError = screen.notice,
                                onAction = handleErrorAction,
                                onDismiss = model::dismiss
                            )
                        }

                        when (targetKey) {
                            "sub:${SubPage.PROOF.name}" -> {
                                ProofPage(model, screen, screen.busy == null && !radio.running)
                            }
                            "sub:${SubPage.RECOVERY_GUIDE.name}" -> {
                                val inst = screen.installation
                                val view = screen.view
                                if (inst != null && view != null) {
                                    RecoveryReadinessScreen(
                                        installation = inst,
                                        view = view,
                                        onExportRegistration = { exportReg.launch("centrium-registration.hex") },
                                        onOpenProof = { subPage = SubPage.PROOF },
                                        onBack = { subPage = SubPage.NONE }
                                    )
                                } else {
                                    EmptyStateCard(
                                        title = "No wallet on device",
                                        body = "Create a testnet wallet first to inspect hardware key status.",
                                        actionLabel = "Back",
                                        onAction = { subPage = SubPage.NONE }
                                    )
                                }
                            }
                            else -> {
                                if (screen.isInitializing || screen.busy == "Opening storage") {
                                    WalletSkeleton(reduceMotion = effectiveReduceMotion)
                                } else if (screen.installation == null || screen.view == null) {
                                    if (screen.busy == null) {
                                        Welcome(model, page.label) {
                                            subPage = SubPage.PROOF
                                            model.showSample(true)
                                        }
                                    }
                                } else {
                                    val installation = requireNotNull(screen.installation)
                                    val view = requireNotNull(screen.view)
                                    val enabled = screen.busy == null && !radio.running
                                    if (radio.running && page != Page.RADIO) {
                                        ActiveRadioStrip(radio.text) { page = Page.RADIO }
                                    }
                                    when (page) {
                                        Page.HOME -> Home(
                                            view = view,
                                            installation = installation,
                                            hideBalance = screen.hideBalance,
                                            enabled = enabled,
                                            model = model,
                                            export = { exportReg.launch("centrium-registration.hex") },
                                            plans = { page = Page.PLAN },
                                            onOpenPay = { page = Page.RADIO },
                                            onOpenActivity = { page = Page.ACTIVITY },
                                            onOpenProof = { subPage = SubPage.PROOF },
                                            onOpenLog = { subPage = SubPage.LOG },
                                            onOpenQrDisplay = { payload, title, sub ->
                                                qrDisplay = Triple(payload, title, sub)
                                            },
                                            onOpenQrScan = {
                                                qrScanAllowed = setOf("account", "payment_request", "plan_invite")
                                            }
                                        )
                                        Page.ACTIVITY -> ActivityTab(
                                            fee = installation.wallet.identity.fee,
                                            onCancel = model::cancelTransfer,
                                            view = view,
                                            hideBalance = screen.hideBalance,
                                            reduceMotion = effectiveReduceMotion,
                                            enabled = enabled,
                                            onSync = model::sync,
                                            onGoPay = { page = Page.RADIO },
                                            onGoProof = { subPage = SubPage.PROOF },
                                            onExportCfr = { planId ->
                                                pendingCfrPlanId = planId
                                                exportCfr.launch("centrium-route-${planId.take(12)}.cfr")
                                            },
                                            onMarkFulfilled = model::markOrderFulfilled
                                        )
                                        Page.RADIO -> PayTab(
                                            view = view,
                                            identity = installation.wallet.identity,
                                            status = radio,
                                            screen = screen,
                                            enabled = enabled,
                                            onOpenPlans = { page = Page.PLAN },
                                            onStopRadio = model.radio::stop,
                                            onExchange = exchange,
                                            onExportCfr = { planId ->
                                                pendingCfrPlanId = planId
                                                exportCfr.launch("centrium-route-${planId.take(12)}.cfr")
                                            },
                                            onCreateOrder = model::createOrder,
                                            onPickCfwFile = { oid ->
                                                pendingOrderIdForCfw = oid
                                                pickCfwOrder.launch(arrayOf("*/*"))
                                            },
                                            onVerifyCfwBytes = model::verifyOrderProofBytes,
                                            onMarkFulfilled = model::markOrderFulfilled,
                                            onClearLastError = model::dismiss,
                                            onShowQr = { payload, title, sub ->
                                                qrDisplay = Triple(payload, title, sub)
                                            }
                                        )
                                        Page.PLAN -> Plans(
                                            view = view,
                                            identity = installation.wallet.identity,
                                            screen = screen,
                                            enabled = enabled,
                                            model = model,
                                            prefillAccount = prefillAccount,
                                            prefillAmount = prefillAmount,
                                            onClearPrefill = {
                                                prefillAccount = ""
                                                prefillAmount = ""
                                            },
                                            onShowQr = { payload, title, sub ->
                                                qrDisplay = Triple(payload, title, sub)
                                            },
                                            onOpenQrScan = { allowed -> qrScanAllowed = allowed },
                                            exchange = { page = Page.RADIO }
                                        )
                                        Page.SETTINGS -> SettingsTab(
                                            view = view,
                                            installation = installation,
                                            screen = screen,
                                            enabled = enabled,
                                            onEndpointCheck = model::endpoint,
                                            onSetPreferences = model::setPreferences,
                                            onOpenRecoveryGuide = { subPage = SubPage.RECOVERY_GUIDE },
                                            onOpenProof = { subPage = SubPage.PROOF },
                                            onOpenLog = { subPage = SubPage.LOG }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    qrDisplay?.let { (payload, title, sub) ->
        QrDisplaySheet(
            payload = payload,
            title = title,
            subtitle = sub,
            onDismiss = { qrDisplay = null }
        )
    }

    qrScanAllowed?.let { allowed ->
        val chain = wallet?.identity?.chain ?: 1L
        QrScannerSheet(
            expectedChain = chain,
            title = when {
                allowed == setOf("plan_invite") -> "Scan Plan Invite"
                allowed == setOf("account", "payment_request") -> "Scan Recipient QR"
                else -> "Scan Centrium QR"
            },
            allowedTypes = allowed,
            onApply = { payload ->
                when (payload) {
                    is QrPayload.Account -> {
                        prefillAccount = payload.account
                        prefillAmount = ""
                        subPage = SubPage.NONE
                        page = Page.PLAN
                    }
                    is QrPayload.PaymentRequest -> {
                        val existingPlan = payload.planId
                        if (existingPlan != null && screen.view?.ids?.contains(existingPlan) == true) {
                            model.select(existingPlan)
                            subPage = SubPage.NONE
                            page = Page.RADIO
                        } else {
                            prefillAccount = payload.account
                            prefillAmount = payload.amount.crx()
                            subPage = SubPage.NONE
                            page = Page.PLAN
                        }
                    }
                    is QrPayload.PlanInvite -> {
                        model.importPlanInvite(payload)
                        subPage = SubPage.NONE
                        page = Page.PLAN
                    }
                }
            },
            onDismiss = { qrScanAllowed = null }
        )
    }
}

@Composable
private fun ActiveRadioStrip(text: String, onOpen: () -> Unit) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .sizeIn(minHeight = 48.dp)
            .testTag("active_radio_strip")
            .clickable(onClick = onOpen),
        shape = RoundedCornerShape(16.dp),
        color = SignalDim,
        border = BorderStroke(1.dp, Signal.copy(alpha = 0.45f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            StatusPill("BLE ACTIVE", Signal)
            Spacer(Modifier.width(10.dp))
            Text(
                text = text,
                modifier = Modifier.weight(1f),
                color = InkPrimary,
                fontSize = 12.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = "Open →",
                color = Signal,
                fontWeight = FontWeight.Bold,
                fontSize = 12.5.sp
            )
        }
    }
}

@Composable
private fun CentriumBottomBar(
    current: Page?,
    radioActive: Boolean,
    reduceMotion: Boolean,
    onSelect: (Page) -> Unit
) {
    val pulse = if (radioActive && !reduceMotion) {
        val inf = rememberInfiniteTransition(label = "payPod")
        inf.animateFloat(
            initialValue = 0.35f,
            targetValue = 0.95f,
            animationSpec = infiniteRepeatable(
                animation = tween(1000, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "payPulse"
        ).value
    } else if (radioActive) 0.75f else 0f

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF0A0D13))
            .navigationBarsPadding()
    ) {
        HorizontalDivider(thickness = 1.dp, color = Hairline)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(68.dp)
                .padding(horizontal = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Page.entries.forEach { option ->
                val active = option == current
                val isCenter = option == Page.RADIO
                val interaction = remember { MutableInteractionSource() }
                if (isCenter) {
                    Box(
                        modifier = Modifier
                            .weight(1.15f)
                            .sizeIn(minWidth = 48.dp, minHeight = 52.dp)
                            .padding(horizontal = 4.dp, vertical = 6.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(if (active) Signal else SignalDim)
                            .border(
                                width = if (radioActive) 1.5.dp else 1.dp,
                                color = when {
                                    active -> Signal
                                    radioActive -> Signal.copy(alpha = pulse)
                                    else -> Signal.copy(alpha = 0.42f)
                                },
                                shape = RoundedCornerShape(16.dp)
                            )
                            .semantics {
                                selected = active
                                role = Role.Tab
                                contentDescription = option.label
                            }
                            .testTag(option.tag)
                            .clickable(interactionSource = interaction, indication = null) { onSelect(option) }
                            .padding(vertical = 5.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            NavGlyph(option, if (active) Color(0xFF041A15) else Signal)
                            Text(
                                text = option.label,
                                color = if (active) Color(0xFF041A15) else Signal,
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1
                            )
                        }
                    }
                } else {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                            .semantics {
                                selected = active
                                role = Role.Tab
                                contentDescription = option.label
                            }
                            .testTag(option.tag)
                            .clickable(interactionSource = interaction, indication = null) { onSelect(option) },
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .width(20.dp)
                                    .height(2.dp)
                                    .clip(CircleShape)
                                    .background(if (active) Signal else Color.Transparent)
                            )
                            NavGlyph(option, if (active) Signal else InkTertiary)
                            Text(
                                text = option.label,
                                color = if (active) InkPrimary else InkTertiary,
                                fontSize = 10.5.sp,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                                maxLines = 1
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SyncGlyph(color: Color) {
    Canvas(Modifier.size(13.dp)) {
        val w = size.width
        val stroke = 1.6.dp.toPx()
        drawArc(
            color = color,
            startAngle = -55f,
            sweepAngle = 250f,
            useCenter = false,
            style = Stroke(stroke, cap = StrokeCap.Round)
        )
        drawLine(color, Offset(w * 0.72f, w * 0.14f), Offset(w * 0.88f, w * 0.28f), stroke, StrokeCap.Round)
        drawLine(color, Offset(w * 0.88f, w * 0.28f), Offset(w * 0.68f, w * 0.36f), stroke, StrokeCap.Round)
    }
}

@Composable
private fun NavGlyph(page: Page, color: Color) {
    Canvas(Modifier.size(21.dp)) {
        val w = size.width
        val s = w * 0.08f
        fun p(x: Float, y: Float) = Offset(w * x, w * y)
        fun line(x: Float, y: Float, a: Float, b: Float) = drawLine(color, p(x, y), p(a, b), s, StrokeCap.Round)
        when (page) {
            Page.HOME -> {
                drawRoundRect(
                    color = color,
                    topLeft = p(0.09f, 0.22f),
                    size = Size(0.82f * w, 0.60f * w),
                    cornerRadius = CornerRadius(0.14f * w),
                    style = Stroke(s)
                )
                line(0.14f, 0.38f, 0.86f, 0.38f)
                drawCircle(color, s * 0.9f, p(0.73f, 0.58f))
            }
            Page.ACTIVITY -> {
                drawCircle(color, 0.38f * w, p(0.50f, 0.50f), style = Stroke(s))
                line(0.50f, 0.28f, 0.50f, 0.52f)
                line(0.50f, 0.52f, 0.68f, 0.64f)
            }
            Page.RADIO -> {
                line(0.14f, 0.34f, 0.84f, 0.34f)
                line(0.67f, 0.17f, 0.85f, 0.34f)
                line(0.86f, 0.66f, 0.16f, 0.66f)
                line(0.15f, 0.66f, 0.33f, 0.83f)
            }
            Page.PLAN -> {
                line(0.22f, 0.26f, 0.74f, 0.50f)
                line(0.22f, 0.74f, 0.74f, 0.50f)
                line(0.22f, 0.26f, 0.22f, 0.74f)
                for ((x, y) in listOf(0.22f to 0.26f, 0.22f to 0.74f, 0.76f to 0.50f)) {
                    drawCircle(color, 0.12f * w, p(x, y))
                }
            }
            Page.SETTINGS -> {
                drawCircle(color, 0.16f * w, p(0.50f, 0.50f), style = Stroke(s))
                drawCircle(color, 0.36f * w, p(0.50f, 0.50f), style = Stroke(s))
            }
        }
    }
}

@Composable
internal fun ProtocolInspector(
    modifier: Modifier,
    enabled: Boolean,
    onBack: () -> Unit,
    export: () -> Unit
) {
    val events by Inspector.events.collectAsState()
    var filter by rememberSaveable { mutableIntStateOf(0) }
    var showPreview by rememberSaveable { mutableStateOf(false) }
    val filtered = remember(events, filter) {
        val list = events.asReversed()
        when (filter) {
            1 -> list.filter { it.stage in setOf("ATT", "RX", "TX", "READ", "BLE", "MTU", "ADV", "GATT") }
            2 -> list.filter { it.stage in setOf("SIGN", "HMAC", "VERIFY", "P256", "CRC", "ATTEST", "KEY", "CFW1") }
            3 -> list.filter { it.stage in setOf("ERROR", "RETRY") }
            else -> list
        }
    }
    Column(
        modifier = modifier
            .padding(top = 14.dp)
            .testTag("protocol_inspector_screen"),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Head("Protocol log", "${events.size} / 512 events · keys & raw packets omitted")
            }
            TextButton(
                onClick = onBack,
                modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)
            ) {
                Text("Back", color = Ice, fontWeight = FontWeight.SemiBold)
            }
        }
        SegmentedControl(
            options = listOf("All", "BLE", "Crypto", "Errors"),
            selected = filter,
            tagPrefix = "log_filter",
            onSelect = { filter = it }
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SecondaryAction(
                text = if (showPreview) "Hide preview" else "Preview .txt",
                enabled = events.isNotEmpty(),
                modifier = Modifier.weight(1f),
                onClick = { showPreview = !showPreview }
            )
            SecondaryAction(
                text = "Export .txt",
                enabled = enabled && events.isNotEmpty(),
                modifier = Modifier.weight(1f),
                onClick = export
            )
            SecondaryAction(
                text = "Clear",
                enabled = events.isNotEmpty(),
                textColor = InkSecondary,
                modifier = Modifier.weight(0.65f),
                onClick = Inspector::clear
            )
        }
        if (showPreview && events.isNotEmpty()) {
            VaultCard(containerColor = Surface2) {
                Eyebrow("Anonymized .txt export preview")
                Text(
                    text = Inspector.export().lines().take(8).joinToString("\n"),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    color = Ice,
                    lineHeight = 15.sp
                )
            }
        }
        if (filtered.isEmpty()) {
            EmptyStateCard(
                eyebrow = "Telemetry idle",
                title = if (events.isEmpty()) "No protocol events recorded" else "No matching log events",
                body = if (events.isEmpty()) {
                    "Bluetooth handshakes, keystore signatures, CFW1 checks and RPC sync events will stream here without exposing keys or edge openings."
                } else {
                    "Try selecting All to view all recorded events."
                },
                modifier = Modifier.testTag("log_empty_state")
            )
        }
        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(filtered, key = { it.seq }) { e ->
                val color = when (e.stage) {
                    "ERROR", "RETRY" -> Crimson
                    "ATT", "RX", "TX", "READ", "BLE", "MTU", "ADV", "GATT" -> Ice
                    "SIGN", "HMAC", "VERIFY", "P256", "CRC", "ATTEST", "KEY", "CFW1" -> Signal
                    else -> Gold
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(Surface1)
                        .border(1.dp, Hairline, RoundedCornerShape(14.dp))
                        .padding(12.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Box(
                        modifier = Modifier
                            .width(3.dp)
                            .height(34.dp)
                            .clip(CircleShape)
                            .background(color)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = e.stage,
                                color = color,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.5.sp
                            )
                            Spacer(Modifier.weight(1f))
                            Text(
                                text = "+${e.millis} ms · #${e.seq}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                color = InkTertiary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text(
                            text = e.detail,
                            color = InkPrimary,
                            fontSize = 12.5.sp,
                            lineHeight = 17.sp
                        )
                    }
                }
            }
        }
    }
}
