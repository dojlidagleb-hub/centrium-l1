package org.centrium.frontier

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

@Composable
internal fun ProofPage(model: WalletModel, screen: Screen, enabled: Boolean) {
    val view = screen.view
    val fixed = view?.pin
    val result = screen.proof
    var value by rememberSaveable(fixed) {
        mutableStateOf(fixed ?: result?.takeUnless { it.sample }?.witness?.fingerprint.orEmpty())
    }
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

    Head(
        title = if (result?.sample == true) "Sample receipt" else "Verify a receipt",
        subtitle = "Zero-network cryptographic proof inspection (CFW1)"
    )

    if (result != null && (result.sample || result.witness.fingerprint == pin)) {
        val w = result.witness
        val s = w.snapshot
        val p = s.plan
        val paid = p.weight(s.paid)
        val date = DateTimeFormatter.ofPattern("d MMM uuuu · HH:mm:ss", java.util.Locale.ENGLISH)
            .withZone(ZoneId.systemDefault())
            .format(Instant.ofEpochMilli(w.timestamp))

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("proof_verified_card")
                .clip(RoundedCornerShape(22.dp))
                .background(
                    Brush.linearGradient(
                        listOf(Color(0xFF0B2320), Color(0xFF101826), Color(0xFF0C1018))
                    )
                )
                .border(1.dp, Signal.copy(alpha = 0.35f), RoundedCornerShape(22.dp))
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(13.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    StatusPill(
                        text = if (result.sample) "TESTNET SAMPLE · VERIFIED" else "VERIFIED OFFLINE",
                        color = Signal
                    )
                    Spacer(Modifier.weight(1f))
                    QuorumDots(w.signers, w.size)
                }

                Text(
                    text = buildAnnotatedString {
                        append("${paid.crx()} ")
                        withStyle(SpanStyle(color = Signal, fontSize = 22.sp)) { append("CRX") }
                    },
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 35.sp,
                    lineHeight = 40.sp,
                    color = InkPrimary
                )
                Hint("Total paid to all recipients by block ${s.height}", InkSecondary)

                ReserveSplitBar(
                    paid = paid,
                    refunded = s.refunded,
                    locked = s.locked,
                    total = p.reserve
                )

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(Surface1.copy(alpha = 0.72f))
                        .border(1.dp, Hairline, RoundedCornerShape(14.dp))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    CheckBadgeItem("Committee fingerprint matched")
                    CheckBadgeItem("Simplex hybrid quorum (${w.signers} of ${w.size} votes)")
                    CheckBadgeItem("Merkle state root & collateral conservation")
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    StatTile("Initial reserve", "${p.reserve.crx()} CRX", InkPrimary, Modifier.weight(1f))
                    StatTile("Network", "Chain ${p.chain}", Ice, Modifier.weight(1f))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    StatTile("Plan status", if (s.closed) "Closed" else "Open", if (s.closed) Signal else Gold, Modifier.weight(1f))
                    StatTile("Block time", date, InkSecondary, Modifier.weight(1f))
                }

                if (!result.sample) {
                    Hint(
                        "Historical proof only. Verify Plan ID, recipient and amount carefully — an older receipt can describe an earlier state.",
                        Gold
                    )
                }
            }
        }

        if (result.sample) {
            VaultCard(modifier = Modifier.testTag("proof_tamper_lab")) {
                Eyebrow("Interactive Time-Travel & Tamper Lab")
                Text("Try it yourself", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                SegmentedControl(
                    options = listOf("Block 29 · Locked", "Block 149 · Settled"),
                    selected = if (s.closed) 1 else 0,
                    tagPrefix = "proof_block_segment",
                    onSelect = { idx ->
                        val wantClosed = idx == 1
                        if (wantClosed != s.closed && enabled) model.showSample(wantClosed)
                    }
                )
                Hint(
                    if (s.closed) "Two recipients settled 7 and 4 CRX. The remaining 5 CRX returned to the sponsor."
                    else "Earlier snapshot of the exact same plan before any BLE handoff — all 16 CRX are locked."
                )

                if (result.tamperRejected) {
                    Surface(
                        modifier = Modifier.testTag("proof_tamper_rejected"),
                        shape = RoundedCornerShape(16.dp),
                        color = CrimsonDim,
                        border = BorderStroke(1.dp, Crimson.copy(alpha = 0.50f))
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            StatusPill("TAMPER DETECTED · REJECTED", Crimson)
                            Text(
                                text = buildAnnotatedString {
                                    append("0110 1010 ")
                                    withStyle(
                                        SpanStyle(
                                            color = Crimson,
                                            fontWeight = FontWeight.Bold,
                                            background = Crimson.copy(alpha = 0.22f)
                                        )
                                    ) { append("[1]") }
                                    append(" 001 0110")
                                },
                                fontFamily = FontFamily.Monospace,
                                fontSize = 13.sp,
                                color = InkSecondary
                            )
                            Hint(
                                "Flipping one bit in the Merkle proof broke the state root check against the signed block. The original receipt file remains untouched.",
                                InkPrimary
                            )
                        }
                    }
                } else {
                    SecondaryAction(
                        text = "Change one bit & verify",
                        enabled = enabled,
                        accentBorder = Gold.copy(alpha = 0.45f),
                        textColor = Gold,
                        modifier = Modifier.testTag("proof_tamper_btn"),
                        onClick = model::tamperSample
                    )
                }
                Hint("Built-in public testnet samples leave your wallet keys and committee settings untouched.")
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            SecondaryAction(
                text = "Save .cfw · ${result.bytes.size} B",
                enabled = enabled,
                accentBorder = Signal.copy(alpha = 0.45f),
                textColor = Signal,
                modifier = Modifier
                    .weight(1.35f)
                    .testTag("proof_save_btn")
            ) {
                save.launch("centrium-${p.id.hex().take(12)}-${s.height}.cfw")
            }
            SecondaryAction(
                text = "Close",
                enabled = enabled,
                textColor = InkSecondary,
                modifier = Modifier
                    .weight(0.65f)
                    .testTag("proof_close_btn"),
                onClick = model::clearProof
            )
        }

        VaultCard {
            Eyebrow("Recipients & Cryptographic Digests")
            if (s.paid == 0) Hint("No payouts finalized by this block height.")
            for (i in bits(s.paid)) {
                HashBox("#$i · ${p.nodes[i].weight.crx()} CRX", p.nodes[i].account.hex())
            }
            HashBox("Plan ID", p.id.hex())
            HashBox("Block ${s.height}", w.block)
            HashBox("Committee fingerprint", w.fingerprint)
        }
        return
    }

    VaultCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Eyebrow("Offline Verifier")
                Text("Verify a .cfw file", style = MaterialTheme.typography.titleLarge, color = InkPrimary)
            }
            StatusPill("0 Network", Ice)
        }
        Hint("Obtain the trusted 64-hex committee fingerprint from genesis.json or an authenticated operator channel.")
        if (fixed != null && !canPin) {
            HashBox("Pinned committee", fixed)
        } else {
            VaultField(
                label = "SHA-256 committee fingerprint",
                value = value,
                onChange = { if (it.length <= 80) value = it },
                lines = 3,
                modifier = Modifier.testTag("proof_pin_field")
            )
            StatusPill(
                text = if (valid) "Valid 64-hex SHA-256" else "${pin.length} / 64 hex chars",
                color = if (valid) Signal else Gold
            )
        }
        PrimaryAction(
            text = "Choose a .cfw file",
            enabled = enabled && valid,
            modifier = Modifier.testTag("proof_choose_file_btn")
        ) {
            model.clearProof()
            open.launch(arrayOf("*/*"))
        }
        Hint("Receipts contain public plan topology, Simplex BFT hybrid votes and a Merkle state path. Checking a file modifies nothing in your wallet.")
    }

    SecondaryAction(
        text = "Verify sample receipt (Airplane Mode Demo)",
        enabled = enabled,
        accentBorder = Signal.copy(alpha = 0.45f),
        textColor = Signal,
        modifier = Modifier.testTag("proof_sample_btn")
    ) { model.showSample(true) }

    if (view != null) {
        VaultCard {
            Eyebrow("Wallet Plan Proofs")
            Text("My plans", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
            if (view.selected.isNotEmpty()) {
                HashBox("Selected plan", view.selected)
                PrimaryAction(
                    text = "Fetch & verify receipt",
                    enabled = enabled && valid && (fixed == null || fixed == pin)
                ) { model.fetchProof(view.selected, pin) }
            }
            if (canPin) {
                Hint("Pin the committee before opening or importing your first plan to enforce Simplex proof checks on every read.")
                SecondaryAction(
                    text = "Pin committee for this wallet",
                    enabled = enabled && valid && pin != fixed
                ) { confirm = true }
            } else if (fixed == null) {
                Hint("This wallet already contains unpinned plans. You can still verify individual receipt files above.", Gold)
            } else {
                StatusPill("Plan proofs enforced", Signal)
            }
        }
    }

    if (confirm) {
        VaultDialog(
            title = "Pin this committee?",
            text = "Verify every character carefully. Once a plan is added, this fingerprint cannot be changed in this wallet.\n\n$pin",
            ok = "Pin committee",
            dismiss = { confirm = false },
            accept = { model.setCommittee(pin) }
        )
    }
}

@Composable
private fun QuorumDots(signers: Int, size: Int) {
    Row(
        modifier = Modifier
            .clip(CircleShape)
            .background(Surface2)
            .border(1.dp, HairlineBright, CircleShape)
            .padding(horizontal = 9.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        val dots = size.coerceIn(1, 8)
        for (i in 0 until dots) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .background(if (i < signers) Signal else HairlineBright, CircleShape)
            )
        }
        Spacer(Modifier.width(2.dp))
        Text(
            text = "$signers/$size",
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 10.5.sp,
            color = InkPrimary
        )
    }
}
