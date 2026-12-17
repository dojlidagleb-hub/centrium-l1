package org.centrium.frontier

import android.app.Application
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import java.io.File
import javax.crypto.KeyGenerator
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w411dp-h915dp-xxhdpi")
class ComposeUiTest {
    @get:Rule val composeRule = createComposeRule()
    @get:Rule val folder = TemporaryFolder()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun cleanEnvironment() {
        Inspector.clear()
        File(app.noBackupFilesDir, "frontier-v1").deleteRecursively()
    }

    private fun newKey() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private fun testWallet(tag: String): Pair<Installation, Journal> {
        val dev = JcaDevice()
        val disk = Journal(File(folder.root, tag), newKey(), ::syncTestDirectory)
        val identity = Identity.create(disk, dev, Tip(17L, 10L, 1000L), LOCAL_RPC, "TEE") { s, d -> Inspector.log(s, d) }
        val wallet = Wallet(identity, disk, dev, { s, d -> Inspector.log(s, d) }) {}
        val install = Installation(wallet, Hardware("TEE", "TEE", "Software"))
        return install to disk
    }

    private fun samplePlan(sponsor: ByteArray, recipient: ByteArray, deadline: Long = 120L): Plan =
        Plan(17L, 0L, deadline, listOf(Vertex(sponsor, 0L, 2), Vertex(recipient, 4 * UNIT, 0)))

    private fun snapshotFor(
        plan: Plan,
        height: Long,
        rows: List<ByteArray?>,
        edges: List<Int> = listOf(0, 0),
        closed: Boolean = false
    ): Snapshot {
        val paid = if (edges[0] and 2 != 0) 2 else 0
        val terminal = paid
        val locked = if (closed || paid != 0) 0L else plan.reserve
        val refunded = plan.reserve - locked - plan.weight(paid)
        val json = JSONObject()
            .put("id", plan.id.hex())
            .put("plan_hex", plan.encode().hex())
            .put("height", height)
            .put("rows", JSONArray(rows.map { it?.hex() ?: JSONObject.NULL }))
            .put("edges", JSONArray(edges))
            .put("ready", !closed && rows.all { it != null })
            .put("closed", closed)
            .put("locked", locked)
            .put("refunded", refunded)
            .put("paid_mask", paid)
            .put("terminal_mask", terminal)
            .put("fork_mask", 0)
        return Snapshot(json, plan.id.hex(), plan.chain)
    }

    @Test
    fun onlineTransferNeedsSeparateReviewAndAnExactAmountIncludingFee() {
        val wallet = testWallet("send").first.wallet
        val identity = wallet.identity
        val funds = Funds(UNIT, 0, 0, false, 20)
        val to = "ab".repeat(32)
        val submissions = mutableListOf<Pair<String, Long>>()
        val view = wallet.view().copy(funds = funds)
        composeRule.setContent {
            CentriumTheme {
                SendDialog(identity, view, true, {}, {}) { address, amount ->
                    submissions.add(address to amount)
                }
            }
        }
        composeRule.onNodeWithTag("send_next").assertIsNotEnabled()
        composeRule.onNodeWithTag("send_to").performTextReplacement(to)
        composeRule.onNodeWithTag("send_amount").performTextReplacement("1")
        composeRule.onNodeWithTag("send_next").assertIsNotEnabled()
        composeRule.onNodeWithText("Max after fee").performScrollTo().performClick()
        composeRule.onNodeWithTag("send_next").performScrollTo().performClick()
        composeRule.onNodeWithText("Review transfer").assertIsDisplayed()
        assertTrue(submissions.isEmpty())
        composeRule.onNodeWithTag("send_next").performScrollTo().performClick()
        assertEquals(listOf(to to (UNIT - identity.fee)), submissions)
    }

    @Test
    fun cancellationRechecksReleaseHeightAndRequiresConfirmation() {
        val held = HeldTransfer("33".repeat(32), "ab".repeat(32), UNIT, 52)
        var view by mutableStateOf(testWallet("cancel").first.wallet.view().copy(height = 50))
        val calls = mutableListOf<HeldTransfer>()
        composeRule.setContent {
            CentriumTheme { HeldCard(held, view, 1000, false, true) { calls.add(it) } }
        }
        composeRule.onNodeWithTag("cancel_transfer").performClick()
        assertTrue(calls.isEmpty())
        composeRule.onNodeWithTag("dialog_confirm").performClick()
        assertEquals(listOf(held), calls)
        view = view.copy(height = 51)
        composeRule.onNodeWithText("Too late to cancel. Sync to check the outcome.").assertIsDisplayed()
    }

    @Test
    fun welcomeOpensProofTamperLabWithoutPermissions() {
        val model = WalletModel(app)
        composeRule.setContent { Centrium(model) }

        composeRule.waitUntil(10_000) {
            composeRule.onAllNodesWithTag("welcome_verify_sample").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("welcome_verify_sample").performScrollTo().performClick()

        composeRule.waitUntil(10_000) {
            composeRule.onAllNodesWithTag("proof_tamper_lab").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("proof_verified_card").assertIsDisplayed()
        composeRule.onNodeWithTag("proof_tamper_btn").performScrollTo().performClick()

        composeRule.waitUntil(10_000) {
            composeRule.onAllNodesWithTag("proof_tamper_rejected").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("proof_tamper_rejected").assertIsDisplayed()
    }

    @Test
    fun walletRendersNotSyncedPrivacyToggleAndQrExchangeSheets() {
        val (install, _) = testWallet("wallet-home")
        val model = WalletModel(app)
        var homeView by mutableStateOf(install.wallet.view())
        var hideBalance by mutableStateOf(false)
        var qrDisplay by mutableStateOf<Triple<QrPayload, String, String>?>(null)
        var showScanner by mutableStateOf(false)
        var appliedPayload by mutableStateOf<QrPayload?>(null)

        composeRule.setContent {
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    Home(
                        view = homeView,
                        installation = install,
                        hideBalance = hideBalance,
                        enabled = true,
                        model = model,
                        export = {},
                        plans = {},
                        onOpenPay = {},
                        onOpenActivity = {},
                        onOpenProof = {},
                        onOpenLog = {},
                        onOpenQrDisplay = { p, t, s -> qrDisplay = Triple(p, t, s) },
                        onOpenQrScan = { showScanner = true }
                    )
                }
                qrDisplay?.let { (p, t, s) ->
                    QrDisplaySheet(payload = p, title = t, subtitle = s, onDismiss = { qrDisplay = null })
                }
                if (showScanner) {
                    QrScannerSheet(
                        expectedChain = 17L,
                        title = "Scan Centrium QR",
                        onApply = { appliedPayload = it },
                        onDismiss = { showScanner = false }
                    )
                }
            }
        }

        composeRule.onNodeWithTag("hero_available_balance").assertTextContains("Not synced")
        homeView = homeView.copy(funds = Funds(25 * UNIT, 0L, 0L, false, 10L))
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("hero_available_balance").assertTextContains("25 CRX")
        hideBalance = true
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("hero_available_balance").assertTextContains("•••••• CRX")

        // Open QR Display sheet via Receive
        composeRule.onNodeWithTag("quick_receive").performClick()
        composeRule.onNodeWithTag("qr_display_sheet").assertIsDisplayed()
        composeRule.onNodeWithTag("qr_display_canvas").assertIsDisplayed()
        composeRule.onNodeWithTag("qr_copy_button").assertIsDisplayed()
        composeRule.onNodeWithTag("qr_display_close").performClick()

        // Open QR Scanner sheet via Scan & verify inline validation + valid decode
        composeRule.onNodeWithTag("quick_scan").performClick()
        composeRule.onNodeWithTag("qr_scanner_sheet").assertIsDisplayed()
        composeRule.onNodeWithTag("qr_mode_1").performClick()

        val wrongNet = QrCodec.encode(QrPayload.Account(99L, "aa".repeat(32)))
        composeRule.onNodeWithTag("qr_paste_field").performTextReplacement(wrongNet)
        composeRule.onNodeWithTag("qr_validation_error").performScrollTo().assertIsDisplayed()
        composeRule.onAllNodesWithText("Wrong network", substring = true)[0].performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag("qr_paste_field").performTextReplacement("{bad-qr")
        composeRule.onNodeWithTag("qr_validation_error").performScrollTo().assertIsDisplayed()
        composeRule.onAllNodesWithText("Unsupported code", substring = true)[0].performScrollTo().assertIsDisplayed()

        val validReq = QrCodec.encode(QrPayload.PaymentRequest(17L, "bb".repeat(32), 2 * UNIT, orderId = "ORD-9"))
        composeRule.onNodeWithTag("qr_paste_field").performTextReplacement(validReq)
        composeRule.onNodeWithTag("qr_parsed_preview").assertIsDisplayed()
        composeRule.onNodeWithTag("qr_apply_button").performScrollTo().performClick()
        assertTrue(appliedPayload is QrPayload.PaymentRequest)
    }

    @Test
    fun plansBlocksDuplicateParticipantNonReadyAndHMinusOneCutoff() {
        val (install, _) = testWallet("wallet-plans")
        val model = WalletModel(app)
        val sponsor = install.wallet.identity.policy.account
        val peerDev = JcaDevice()
        val peerAcc = randomBytes(32)
        val plan = samplePlan(sponsor, peerAcc, deadline = 100L)
        val id = plan.id.hex()
        val row1 = Binding.create(plan, 1, peerDev)

        install.wallet.slots.cache(snapshotFor(plan, 98L, listOf(null, row1)))
        install.wallet.select(id)
        var view by mutableStateOf(install.wallet.view())

        composeRule.setContent {
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    Plans(
                        view = view,
                        identity = install.wallet.identity,
                        screen = Screen(installation = install, view = view, busy = null, isInitializing = false, reduceMotion = true),
                        enabled = true,
                        model = model,
                        onShowQr = { _, _, _ -> },
                        onOpenQrScan = {},
                        exchange = {}
                    )
                }
            }
        }

        // k < n bindings blocks Ready
        composeRule.onNodeWithTag("plan_status_pill").assertTextContains("Waiting for participants (1/2)")
        assertEquals(0, composeRule.onAllNodesWithText("Ready").fetchSemanticsNodes().size)

        // H-1 cutoff banner & disabled bind button
        install.wallet.slots.cache(snapshotFor(plan, 99L, listOf(null, row1)))
        view = install.wallet.view()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("plan_status_pill").assertTextContains("Too late to submit")
        composeRule.onNodeWithTag("plan_too_late_banner").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("plan_bind_button").performScrollTo().assertIsNotEnabled()

        // Duplicate participant address rejected on Create tab
        composeRule.onNodeWithTag("plans_segment_2").performScrollTo().performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("create_plan_target_field").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("create_plan_target_field").performScrollTo().performTextReplacement(sponsor.hex())
        composeRule.onAllNodesWithText("Duplicate participant address", substring = true)[0].assertIsDisplayed()
        composeRule.onNodeWithTag("create_plan_submit_btn").performScrollTo().assertIsNotEnabled()
    }

    @Test
    fun payTabBleIdleStatesCfrConfirmDialogAndMerchantOrderCfwFlow() {
        val (install, disk) = testWallet("wallet-pay")
        val model = WalletModel(app)
        val sponsorDev = JcaDevice()
        val sponsorAcc = randomBytes(32)
        val meAcc = install.wallet.identity.policy.account
        val vectors = JSONObject(requireNotNull(javaClass.getResourceAsStream("/cfw1/vectors.json")).bufferedReader().readText())
        val v101 = vectors.getJSONObject("block101")
        val exp101 = v101.getJSONObject("expected")
        val pin = v101.getString("pin")

        val plan = samplePlan(sponsorAcc, meAcc, deadline = 200L)
        val id = plan.id.hex()
        val rows = listOf(Binding.create(plan, 0, sponsorDev), Binding.create(plan, 1, JcaDevice()))
        val snapReady = snapshotFor(plan, 50L, rows)

        disk.update(id) { rec ->
            rec.put("snapshot", snapReady.json)
            rec.put("observed", System.currentTimeMillis())
            rec.put("in", "00".repeat(154))
            rec.put("path", Route.issue(snapReady.book, null, 1, sponsorDev).encode().hex())
            rec.put("ack", "00".repeat(100))
            rec.put("inAt", System.currentTimeMillis())
        }
        install.wallet.select(id)

        val vectorCfwBytes = requireNotNull(javaClass.getResourceAsStream("/cfw1/block101.cfw")).use(Witness::read)
        val vectorPlanId = exp101.getString("plan")
        val vectorCredit0 = exp101.getJSONArray("credits").getJSONObject(0)
        val vectorRecipient = vectorCredit0.getString("account")
        val vectorAmount = vectorCredit0.getLong("amount")
        val vectorChain = exp101.getLong("chain")
        val orderRegister = OrderRegister(disk)
        orderRegister.createOrder("ORD-CHECKOUT", vectorChain, vectorPlanId, vectorRecipient, vectorAmount, 101L, pin)

        var view by mutableStateOf(install.wallet.view())
        var lastOrderResult by mutableStateOf<OrderImportResult?>(null)
        var lastError by mutableStateOf<String?>(null)
        var exportedPlanId by mutableStateOf<String?>(null)

        val verifyOrderBytes: (String, ByteArray) -> Unit = { oid, raw ->
            try {
                lastError = null
                lastOrderResult = orderRegister.acceptProof(oid, raw)
                view = install.wallet.view()
            } catch (e: Exception) {
                lastError = e.message
            }
        }

        composeRule.setContent {
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    PayTab(
                        view = view,
                        identity = install.wallet.identity,
                        status = RadioStatus(running = false, text = "Bluetooth idle"),
                        screen = Screen(
                            installation = install,
                            view = view,
                            busy = null,
                            isInitializing = false,
                            reduceMotion = true,
                            lastOrderResult = lastOrderResult,
                            lastError = lastError
                        ),
                        enabled = true,
                        onOpenPlans = {},
                        onStopRadio = {},
                        onExchange = { _, _ -> },
                        onExportCfr = { exportedPlanId = it },
                        onCreateOrder = { _, _, _, _, _ -> },
                        onPickCfwFile = { oid -> verifyOrderBytes(oid, vectorCfwBytes) },
                        onVerifyCfwBytes = verifyOrderBytes,
                        onMarkFulfilled = { oid ->
                            orderRegister.markFulfilled(oid)
                            view = install.wallet.view()
                        },
                        onClearLastError = { lastError = null },
                        onShowQr = { _, _, _ -> }
                    )
                }
            }
        }

        // Opening Pay tab does NOT start Bluetooth; distinct delivery states render clearly
        assertFalse(model.radio.status.value.running)
        composeRule.onNodeWithTag("ble_radar_status_pill").assertTextContains("Saved on device · Awaiting network")

        view = view.copy(receipt = true, sentTo = 1)
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("ble_radar_status_pill").assertTextContains("Transferred · Awaiting network")

        val snapPaid = snapshotFor(plan, 60L, rows, edges = listOf(2, 0))
        view = view.copy(snapshot = snapPaid, pin = pin)
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("ble_radar_status_pill").assertTextContains("Payout verified")

        // Restore saved-on-device view so canExportCfr = true for Accept payment export dialog test
        view = install.wallet.view()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("pay_mode_1").performScrollTo().performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("export_cfr_button").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("export_cfr_button").performScrollTo().performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("dialog_confirm").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("dialog_confirm").performClick()
        assertEquals(id, exportedPlanId)

        // Open Verify .cfw sheet for ORD-CHECKOUT -> bad proof rejected -> valid CFW1 accepted -> Mark fulfilled -> Already fulfilled
        composeRule.onNodeWithTag("order_verify_cfw_ORD-CHECKOUT").performScrollTo().performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("order_proof_sheet").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("order_proof_sheet").assertIsDisplayed()

        composeRule.onNodeWithTag("order_cfw_paste_field").performScrollTo().performTextReplacement("deadbeef")
        composeRule.onNodeWithTag("order_verify_pasted_cfw_btn").performScrollTo().performClick()
        composeRule.onAllNodesWithText("Invalid proof", substring = true)[0].performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag("order_choose_cfw_file_btn").performScrollTo().performClick()
        composeRule.onAllNodesWithText("Payout verified", substring = true)[0].performScrollTo().assertIsDisplayed()
        composeRule.onAllNodesWithText(vectorCredit0.getString("credit_id"), substring = true)[0].performScrollTo().assertIsDisplayed()

        composeRule.onNodeWithTag("sheet_mark_fulfilled_btn").performScrollTo().performClick()
        composeRule.onNodeWithTag("sheet_already_fulfilled_btn").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("sheet_already_fulfilled_btn").assertIsNotEnabled()
    }

    @Test
    fun activityEmptyStateFilterChipsAndDetailSheetWork() {
        val (install, _) = testWallet("wallet-activity")
        var view by mutableStateOf(install.wallet.view())

        composeRule.setContent {
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    ActivityTab(
                        view = view,
                        hideBalance = false,
                        reduceMotion = true,
                        enabled = true,
                        onSync = {},
                        onGoPay = {},
                        onGoProof = {},
                        onExportCfr = {},
                        onMarkFulfilled = {}
                    )
                }
            }
        }

        composeRule.onNodeWithTag("activity_empty_state").assertIsDisplayed()

        val activityItem = ActivityItem(
            id = "plan:test1",
            planId = "11".repeat(32),
            chain = 17L,
            direction = ActivityDirection.RECEIVED,
            amount = 4 * UNIT,
            fee = 1000L,
            counterparty = "22".repeat(32),
            orderId = "ORD-A1",
            txHashPrefix = "abcd1234",
            height = 101L,
            deadline = 200L,
            timestamp = System.currentTimeMillis(),
            state = DeliveryState.PAYOUT_VERIFIED,
            verifiedByCfw1 = true,
            creditId = "33".repeat(32),
            refundAmount = null,
            detail = "Verified by CFW1 proof at block 101"
        )
        view = view.copy(activities = listOf(activityItem))
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("activity_row_plan:test1").assertIsDisplayed()
        composeRule.onNodeWithTag("activity_filter_pending").performClick()
        composeRule.onNodeWithTag("activity_filter_empty_state").assertIsDisplayed()
        composeRule.onNodeWithTag("activity_filter_all").performClick()
        composeRule.onNodeWithTag("activity_row_plan:test1").performClick()
        composeRule.onNodeWithTag("activity_detail_sheet").assertIsDisplayed()
    }

    @Test
    fun settingsHardwareMatrixRecoveryGuideReduceMotionAndProtocolLog() {
        val (install, _) = testWallet("wallet-settings")
        val view = install.wallet.view()
        var showRecovery by mutableStateOf(false)
        var showLog by mutableStateOf(false)
        var reduceMotion by mutableStateOf(false)

        composeRule.setContent {
            CentriumTheme {
                when {
                    showLog -> ProtocolInspector(
                        modifier = Modifier.fillMaxSize(),
                        enabled = true,
                        onBack = { showLog = false },
                        export = {}
                    )
                    showRecovery -> Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                        RecoveryReadinessScreen(
                            installation = install,
                            view = view,
                            onExportRegistration = {},
                            onOpenProof = {},
                            onBack = { showRecovery = false }
                        )
                    }
                    else -> Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                        SettingsTab(
                            view = view,
                            installation = install,
                            screen = Screen(installation = install, view = view, busy = null, isInitializing = false, reduceMotion = reduceMotion),
                            enabled = true,
                            onEndpointCheck = {},
                            onSetPreferences = { rm, _, _, _ -> reduceMotion = rm },
                            onOpenRecoveryGuide = { showRecovery = true },
                            onOpenProof = {},
                            onOpenLog = { showLog = true }
                        )
                    }
                }
            }
        }

        composeRule.onNodeWithTag("settings_security_card").assertIsDisplayed()
        composeRule.onAllNodesWithText("P-256", substring = true, ignoreCase = true)[0].assertIsDisplayed()
        composeRule.onAllNodesWithText("HMAC", substring = true, ignoreCase = true)[0].assertIsDisplayed()
        composeRule.onAllNodesWithText("AES-GCM", substring = true, ignoreCase = true)[0].assertIsDisplayed()
        composeRule.onAllNodesWithText("Software-wrapped", substring = true)[0].assertIsDisplayed()
        composeRule.onNodeWithTag("settings_device_only_badge").assertIsDisplayed()
        composeRule.onAllNodesWithText("Device only · No recovery phrase", substring = true)[0].assertIsDisplayed()

        composeRule.onNodeWithTag("settings_reduce_motion_switch").performScrollTo().performClick()
        assertTrue(reduceMotion)

        composeRule.onNodeWithTag("settings_recovery_guide_btn").performScrollTo().performClick()
        composeRule.onNodeWithTag("recovery_readiness_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Back").performClick()

        composeRule.onNodeWithTag("settings_open_log_btn").performScrollTo().performClick()
        composeRule.onNodeWithTag("protocol_inspector_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("log_filter_2").performClick()
        composeRule.onNodeWithTag("log_filter_0").performClick()
    }

    @Test
    fun skeletonLoaderAndActionableErrorCardsRenderExpectedGuidance() {
        var mode by mutableStateOf(0)
        composeRule.setContent {
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    when (mode) {
                        0 -> WalletSkeleton(reduceMotion = true)
                        1 -> ActionableErrorBanner("Camera unavailable", onAction = {}, onDismiss = {})
                        2 -> ActionableErrorBanner("Order mismatch · expected 4 CRX", onAction = {}, onDismiss = {})
                        else -> ActionableErrorBanner("Too late to submit", onAction = {}, onDismiss = {})
                    }
                }
            }
        }

        composeRule.onNodeWithTag("wallet_skeleton").assertIsDisplayed()

        mode = 1
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("error_state_card").assertIsDisplayed()
        composeRule.onAllNodesWithText("Camera unavailable", substring = true)[0].assertIsDisplayed()

        mode = 2
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("error_state_card").assertIsDisplayed()
        composeRule.onAllNodesWithText("Order mismatch", substring = true)[0].assertIsDisplayed()

        mode = 3
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("error_state_card").assertIsDisplayed()
        composeRule.onAllNodesWithText("Too late to submit", substring = true)[0].assertIsDisplayed()
    }

    @Test
    fun longOrderIdPaymentQrRendersWithoutCrash() {
        val (install, disk) = testWallet("wallet-long-oid")
        val plan = samplePlan(randomBytes(32), install.wallet.identity.policy.account, deadline = 200L)
        val longOrderId = "ORDER-2026-CONFERENCE-BOOTH-000000000001"
        assertEquals(40, longOrderId.length)
        OrderRegister(disk).createOrder(
            orderId = longOrderId,
            chain = 17L,
            planId = plan.id.hex(),
            recipient = install.wallet.identity.policy.account.hex(),
            expectedAmount = 4 * UNIT,
            minHeight = 10L,
            pin = "aa".repeat(32)
        )
        val view = install.wallet.view()
        var qrDisplay by mutableStateOf<Triple<QrPayload, String, String>?>(null)

        composeRule.setContent {
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    PayTab(
                        view = view,
                        identity = install.wallet.identity,
                        status = RadioStatus(running = false, text = "Bluetooth idle"),
                        screen = Screen(installation = install, view = view, busy = null, isInitializing = false, reduceMotion = true),
                        enabled = true,
                        onOpenPlans = {},
                        onStopRadio = {},
                        onExchange = { _, _ -> },
                        onExportCfr = {},
                        onCreateOrder = { _, _, _, _, _ -> },
                        onPickCfwFile = {},
                        onVerifyCfwBytes = { _, _ -> },
                        onMarkFulfilled = {},
                        onClearLastError = {},
                        onShowQr = { p, t, s -> qrDisplay = Triple(p, t, s) }
                    )
                }
                qrDisplay?.let { (p, t, s) ->
                    QrDisplaySheet(payload = p, title = t, subtitle = s, onDismiss = { qrDisplay = null })
                }
            }
        }

        composeRule.onNodeWithTag("pay_mode_1").performScrollTo().performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("order_qr_$longOrderId").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("order_qr_$longOrderId").performScrollTo().performClick()
        composeRule.onNodeWithTag("qr_display_sheet").assertIsDisplayed()
        composeRule.onNodeWithTag("qr_display_canvas").assertIsDisplayed()
    }

    @Test
    fun verifyOrderProofSheetActionableErrorClearsCleanly() {
        val (install, disk) = testWallet("wallet-clear-err")
        val order = OrderRegister(disk).createOrder(
            orderId = "ORD-ERR-CLEAR",
            chain = 17L,
            planId = "11".repeat(32),
            recipient = install.wallet.identity.policy.account.hex(),
            expectedAmount = 4 * UNIT,
            minHeight = 10L,
            pin = "aa".repeat(32)
        )
        var lastError by mutableStateOf<String?>("Invalid proof · tampered")
        var pickCount = 0

        composeRule.setContent {
            CentriumTheme {
                VerifyOrderProofSheet(
                    order = order,
                    lastOrderResult = null,
                    lastError = lastError,
                    onClearLastError = { lastError = null },
                    onPickFile = { pickCount++ },
                    onVerifyBytes = { _ -> },
                    onMarkFulfilled = {},
                    onDismiss = {}
                )
            }
        }

        composeRule.onNodeWithTag("error_state_card").performScrollTo().assertIsDisplayed()
        composeRule.onAllNodesWithText("Invalid proof", substring = true)[0].assertIsDisplayed()
        composeRule.onNodeWithText("Choose another .cfw").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(1, pickCount)
        assertNull(lastError)
        assertTrue(composeRule.onAllNodesWithTag("error_state_card").fetchSemanticsNodes().isEmpty())
    }

    @Test
    fun activityDetailDialogExportCfrRequiresConfirmationDialog() {
        val (install, disk) = testWallet("wallet-act-cfr")
        val sponsorDev = JcaDevice()
        val sponsorAcc = randomBytes(32)
        val meAcc = install.wallet.identity.policy.account
        val plan = samplePlan(sponsorAcc, meAcc, deadline = 200L)
        val id = plan.id.hex()
        val rows = listOf(Binding.create(plan, 0, sponsorDev), Binding.create(plan, 1, JcaDevice()))
        val snapReady = snapshotFor(plan, 50L, rows)

        disk.update(id) { rec ->
            rec.put("snapshot", snapReady.json)
            rec.put("observed", System.currentTimeMillis())
            rec.put("in", "00".repeat(154))
            rec.put("path", Route.issue(snapReady.book, null, 1, sponsorDev).encode().hex())
            rec.put("ack", "00".repeat(100))
            rec.put("inAt", System.currentTimeMillis())
        }
        install.wallet.select(id)
        val view = install.wallet.view()
        assertTrue(view.canExportCfr)
        var exportedId: String? = null

        composeRule.setContent {
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    ActivityTab(
                        view = view,
                        hideBalance = false,
                        reduceMotion = true,
                        enabled = true,
                        onSync = {},
                        onGoPay = {},
                        onGoProof = {},
                        onExportCfr = { exportedId = it },
                        onMarkFulfilled = {}
                    )
                }
            }
        }

        composeRule.onNodeWithTag("activity_row_plan:$id").performScrollTo().performClick()
        composeRule.onNodeWithTag("activity_detail_sheet").assertIsDisplayed()
        composeRule.onNodeWithTag("activity_export_cfr_btn").performScrollTo().performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("dialog_confirm").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Export .cfr route?").assertIsDisplayed()
        composeRule.onNodeWithTag("dialog_dismiss").assertIsDisplayed()
        assertNull(exportedId)

        composeRule.onNodeWithTag("dialog_dismiss").performClick()
        composeRule.waitForIdle()
        assertNull(exportedId)

        composeRule.onNodeWithTag("activity_export_cfr_btn").performScrollTo().performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("dialog_confirm").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("dialog_confirm").performClick()
        assertEquals(id, exportedId)
    }

    @Test
    fun realUiClicksToggleBalancePrivacyAndDeadlineAlerts() {
        val (install, _) = testWallet("wallet-prefs-click")
        val model = WalletModel(app)
        var homeView by mutableStateOf(install.wallet.view())
        var showSettings by mutableStateOf(false)
        var prefsScreen by mutableStateOf(
            Screen(
                installation = install,
                view = homeView,
                busy = null,
                isInitializing = false,
                reduceMotion = false,
                haptics = true,
                hideBalance = false,
                deadlineAlerts = true
            )
        )

        composeRule.setContent {
            val modelState by model.state.collectAsState()
            CentriumTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    if (!showSettings) {
                        Home(
                            view = homeView,
                            installation = install,
                            hideBalance = modelState.hideBalance,
                            enabled = true,
                            model = model,
                            export = {},
                            plans = {},
                            onOpenPay = {},
                            onOpenActivity = {},
                            onOpenProof = {},
                            onOpenLog = {},
                            onOpenQrDisplay = { _, _, _ -> },
                            onOpenQrScan = {}
                        )
                    } else {
                        SettingsTab(
                            view = homeView,
                            installation = install,
                            screen = prefsScreen,
                            enabled = true,
                            onEndpointCheck = {},
                            onSetPreferences = { rm, hp, hb, da ->
                                install.wallet.setPreferences(rm, hp, hb, da)
                                prefsScreen = prefsScreen.copy(
                                    reduceMotion = rm,
                                    haptics = hp,
                                    hideBalance = hb,
                                    deadlineAlerts = da
                                )
                            },
                            onOpenRecoveryGuide = {},
                            onOpenProof = {},
                            onOpenLog = {}
                        )
                    }
                }
            }
        }

        // Part A: Clicking balance_privacy_toggle flips model hideBalance & toggles 25 CRX <-> •••••• CRX (and keeps Not synced when funds == null)
        composeRule.onNodeWithTag("hero_available_balance").assertTextContains("Not synced")
        composeRule.onNodeWithTag("balance_privacy_toggle").performClick()
        composeRule.waitForIdle()
        assertTrue(model.state.value.hideBalance)
        composeRule.onNodeWithTag("hero_available_balance").assertTextContains("Not synced")

        homeView = homeView.copy(funds = Funds(25 * UNIT, 0L, 0L, false, 10L))
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("hero_available_balance").assertTextContains("•••••• CRX")

        composeRule.onNodeWithTag("balance_privacy_toggle").performClick()
        composeRule.waitForIdle()
        assertFalse(model.state.value.hideBalance)
        composeRule.onNodeWithTag("hero_available_balance").assertTextContains("25 CRX")

        // Part B: Clicking settings_deadline_alerts_switch persists deadlineAlerts in Wallet settings
        showSettings = true
        composeRule.waitForIdle()
        assertTrue(install.wallet.readPreferences().deadlineAlerts)
        composeRule.onNodeWithTag("settings_deadline_alerts_switch").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertFalse(prefsScreen.deadlineAlerts)
        assertFalse(install.wallet.readPreferences().deadlineAlerts)

        composeRule.onNodeWithTag("settings_deadline_alerts_switch").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertTrue(prefsScreen.deadlineAlerts)
        assertTrue(install.wallet.readPreferences().deadlineAlerts)
    }
}
