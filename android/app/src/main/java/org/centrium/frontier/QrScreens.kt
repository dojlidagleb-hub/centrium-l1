package org.centrium.frontier

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import java.util.concurrent.Executors

@Composable
internal fun QrDisplaySheet(
    payload: QrPayload,
    title: String,
    subtitle: String,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val encodedResult = remember(payload) { runCatching { QrCodec.encode(payload) } }
    val encoded = encodedResult.getOrNull()
    val matrixResult = remember(encoded) {
        encoded?.let { runCatching { QrCodec.renderMatrix(it, 256) } }
    }
    val matrix = matrixResult?.getOrNull()
    val encodeError = encodedResult.exceptionOrNull()?.message ?: matrixResult?.exceptionOrNull()?.message
    var copied by remember(encoded) { mutableStateOf(false) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 24.dp)
                .widthIn(max = 560.dp)
                .testTag("qr_display_sheet"),
            shape = RoundedCornerShape(24.dp),
            color = Surface1,
            border = BorderStroke(1.dp, HairlineBright)
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Eyebrow("Centrium QR v1 · Chain #${payload.chain}", Signal)
                        Text(title, style = MaterialTheme.typography.titleLarge, color = InkPrimary)
                    }
                    TextButton(
                        onClick = onDismiss,
                        modifier = Modifier
                            .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                            .testTag("qr_display_close")
                    ) {
                        Text("Close", color = InkSecondary)
                    }
                }
                Hint(subtitle, InkSecondary)

                if (encodeError != null || encoded == null || matrix == null) {
                    ErrorStateCard(
                        guidance = mapActionableError(encodeError ?: "Unsupported code"),
                        modifier = Modifier.testTag("qr_display_error"),
                        onAction = { onDismiss() }
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(20.dp))
                            .background(Color.White)
                            .padding(18.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Canvas(
                            modifier = Modifier
                                .size(220.dp)
                                .testTag("qr_display_canvas")
                                .semantics {
                                    contentDescription = "Scannable QR code for $title"
                                }
                        ) {
                            val cellW = size.width / matrix.width.toFloat()
                            val cellH = size.height / matrix.height.toFloat()
                            for (y in 0 until matrix.height) {
                                for (x in 0 until matrix.width) {
                                    if (matrix[x, y]) {
                                        drawRect(
                                            color = Color(0xFF07090D),
                                            topLeft = Offset(x * cellW, y * cellH),
                                            size = Size(cellW + 0.5f, cellH + 0.5f)
                                        )
                                    }
                                }
                            }
                        }
                    }

                    QrPayloadSummaryCard(payload)

                    if (payload is QrPayload.PlanInvite) {
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = GoldDim,
                            border = BorderStroke(1.dp, Gold.copy(alpha = 0.35f))
                        ) {
                            Text(
                                text = "Trusted committee pin is excluded from plan invites and must be exchanged over a separate authenticated channel.",
                                modifier = Modifier.padding(12.dp),
                                color = Gold,
                                fontSize = 12.sp,
                                lineHeight = 17.sp
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        PrimaryAction(
                            text = if (copied) "Copied QR JSON" else "Copy",
                            modifier = Modifier
                                .weight(1f)
                                .testTag("qr_copy_button"),
                            onClick = {
                                context.getSystemService(ClipboardManager::class.java)
                                    .setPrimaryClip(ClipData.newPlainText(title, encoded))
                                copied = true
                            }
                        )
                        SecondaryAction(
                            text = "Share",
                            modifier = Modifier
                                .weight(1f)
                                .testTag("qr_share_button"),
                            onClick = {
                                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_SUBJECT, title)
                                    putExtra(Intent.EXTRA_TEXT, encoded)
                                }
                                context.startActivity(Intent.createChooser(sendIntent, title))
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun QrScannerSheet(
    expectedChain: Long,
    title: String,
    allowedTypes: Set<String> = setOf("account", "payment_request", "plan_invite"),
    onApply: (QrPayload) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val hasCameraFeature = remember(context) {
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
    }
    var cameraGranted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var mode by rememberSaveable { mutableIntStateOf(if (cameraGranted && hasCameraFeature) 0 else 1) }
    var rawInput by rememberSaveable { mutableStateOf("") }
    var cameraPaused by rememberSaveable { mutableStateOf(false) }
    var cameraError by remember { mutableStateOf<String?>(null) }

    val requestCamera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        cameraGranted = granted
        if (granted) {
            cameraError = null
            cameraPaused = false
            mode = 0
        } else {
            cameraError = "Camera unavailable · permission denied"
            mode = 1
        }
    }

    val importFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val loaded = runCatching {
                requireNotNull(context.contentResolver.openInputStream(uri)).use { input ->
                    val bytes = input.readBytes()
                    require(bytes.size <= QrCodec.MAX_BYTES) { "Unsupported code" }
                    bytes.toString(Charsets.UTF_8)
                }
            }
            loaded.onSuccess {
                rawInput = it.trim()
            }.onFailure {
                rawInput = ""
                cameraError = it.message ?: "Unsupported code"
            }
        }
    }

    val decodedResult = remember(rawInput, expectedChain, allowedTypes) {
        if (rawInput.isBlank()) null
        else runCatching {
            val parsed = QrCodec.decode(rawInput, expectedChain)
            val kind = when (parsed) {
                is QrPayload.Account -> "account"
                is QrPayload.PaymentRequest -> "payment_request"
                is QrPayload.PlanInvite -> "plan_invite"
            }
            require(kind in allowedTypes) { "Unsupported code" }
            parsed
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 20.dp)
                .widthIn(max = 580.dp)
                .testTag("qr_scanner_sheet"),
            shape = RoundedCornerShape(24.dp),
            color = Surface1,
            border = BorderStroke(1.dp, HairlineBright)
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Eyebrow("QR Exchange · Chain #$expectedChain", Ice)
                        Text(title, style = MaterialTheme.typography.titleLarge, color = InkPrimary)
                    }
                    TextButton(
                        onClick = onDismiss,
                        modifier = Modifier
                            .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                            .testTag("qr_scanner_close")
                    ) {
                        Text("Close", color = InkSecondary)
                    }
                }

                SegmentedControl(
                    options = listOf("Camera", "Paste / Import"),
                    selected = mode,
                    tagPrefix = "qr_mode",
                    onSelect = { mode = it }
                )

                if (mode == 0) {
                    if (!hasCameraFeature) {
                        ErrorStateCard(
                            guidance = mapActionableError("Camera unavailable"),
                            onAction = { mode = 1 }
                        )
                    } else if (!cameraGranted) {
                        VaultCard(containerColor = Surface2) {
                            Eyebrow("Camera Permission")
                            Text("Enable camera to scan QR codes", style = MaterialTheme.typography.titleMedium, color = InkPrimary)
                            Hint("Camera access is only used locally while this scanner is open. Or switch to Paste / Import at any time.")
                            PrimaryAction(
                                text = "Enable Camera",
                                modifier = Modifier.testTag("qr_enable_camera"),
                                onClick = { requestCamera.launch(Manifest.permission.CAMERA) }
                            )
                            SecondaryAction(
                                text = "Use Paste / Import instead",
                                onClick = { mode = 1 }
                            )
                        }
                    } else if (cameraError != null) {
                        ErrorStateCard(
                            guidance = mapActionableError(cameraError!!),
                            onAction = { mode = 1 }
                        )
                    } else if (cameraPaused && rawInput.isNotBlank()) {
                        VaultCard(containerColor = Surface2, accentBorder = Signal.copy(alpha = 0.4f)) {
                            StatusPill("QR captured · camera paused", Signal)
                            SecondaryAction(
                                text = "Scan another code",
                                onClick = {
                                    rawInput = ""
                                    cameraPaused = false
                                }
                            )
                        }
                    } else {
                        CameraQrPreview(
                            onDecoded = { text ->
                                rawInput = text
                                cameraPaused = true
                            },
                            onCameraUnavailable = { err ->
                                cameraError = err
                            }
                        )
                    }
                }

                if (mode == 1) {
                    VaultField(
                        label = "Paste QR / JSON payload",
                        value = rawInput,
                        onChange = {
                            rawInput = it
                            cameraError = null
                        },
                        lines = 4,
                        placeholder = "{\"v\":1,\"type\":\"account\",\"chain\":$expectedChain,...}",
                        modifier = Modifier.testTag("qr_paste_field")
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        SecondaryAction(
                            text = "Import file",
                            modifier = Modifier
                                .weight(1f)
                                .testTag("qr_import_file_button"),
                            onClick = { importFile.launch(arrayOf("application/json", "text/plain", "*/*")) }
                        )
                        if (rawInput.isNotBlank()) {
                            SecondaryAction(
                                text = "Clear",
                                textColor = InkSecondary,
                                modifier = Modifier.weight(0.6f),
                                onClick = {
                                    rawInput = ""
                                    cameraError = null
                                }
                            )
                        }
                    }
                    if (cameraError != null && rawInput.isBlank()) {
                        ErrorStateCard(
                            guidance = mapActionableError(cameraError!!),
                            modifier = Modifier.testTag("qr_validation_error"),
                            onAction = { cameraError = null }
                        )
                    }
                }

                if (decodedResult != null) {
                    decodedResult.onFailure { err ->
                        val msg = err.message ?: "Unsupported code"
                        ErrorStateCard(
                            guidance = mapActionableError(msg),
                            modifier = Modifier.testTag("qr_validation_error"),
                            onAction = {
                                rawInput = ""
                                cameraPaused = false
                            }
                        )
                    }
                    decodedResult.onSuccess { payload ->
                        QrPayloadSummaryCard(
                            payload = payload,
                            modifier = Modifier.testTag("qr_parsed_preview")
                        )
                        PrimaryAction(
                            text = "Apply",
                            modifier = Modifier.testTag("qr_apply_button"),
                            onClick = {
                                onApply(payload)
                                onDismiss()
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun QrPayloadSummaryCard(payload: QrPayload, modifier: Modifier = Modifier) {
    VaultCard(
        modifier = modifier,
        containerColor = Surface2,
        accentBorder = Signal.copy(alpha = 0.35f)
    ) {
        when (payload) {
            is QrPayload.Account -> {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Eyebrow("Account QR", Signal)
                    Spacer(Modifier.weight(1f))
                    StatusPill("Chain #${payload.chain}", Ice)
                }
                payload.label?.let { MetricRow("Label", it, InkPrimary, mono = false) }
                Text(
                    text = payload.account,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = Ice,
                    lineHeight = 16.sp
                )
            }
            is QrPayload.PaymentRequest -> {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Eyebrow("Payment Request", Signal)
                    Spacer(Modifier.weight(1f))
                    StatusPill("${payload.amount.crx()} CRX", Signal)
                }
                MetricRow("Chain", "#${payload.chain}")
                payload.orderId?.let { MetricRow("Order ID", it) }
                payload.minHeight?.let { MetricRow("Min height", "$it") }
                payload.label?.let { MetricRow("Label", it, InkPrimary, mono = false) }
                Text(
                    text = "To: ${payload.account}",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = Ice,
                    lineHeight = 16.sp
                )
                payload.planId?.let {
                    Text(
                        text = "Plan: $it",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = InkSecondary,
                        lineHeight = 16.sp
                    )
                }
            }
            is QrPayload.PlanInvite -> {
                val plan = payload.plan
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Eyebrow("Plan Invitation", Ice)
                    Spacer(Modifier.weight(1f))
                    StatusPill("${plan.n} participants", Ice)
                }
                MetricRow("Chain", "#${payload.chain}")
                MetricRow("Reserve", "${plan.reserve.crx()} CRX", Signal)
                MetricRow("Deadline H", "${plan.deadline}", Gold)
                Text(
                    text = "Plan ID: ${payload.planId}",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = Ice,
                    lineHeight = 16.sp
                )
            }
        }
    }
}

@Composable
private fun CameraQrPreview(
    onDecoded: (String) -> Unit,
    onCameraUnavailable: (String) -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember { PreviewView(context) }

    DisposableEffect(lifecycleOwner) {
        var provider: ProcessCameraProvider? = null
        val future = ProcessCameraProvider.getInstance(context)
        future.addListener(
            {
                try {
                    val camProvider = future.get()
                    provider = camProvider
                    val preview = Preview.Builder().build().also {
                        it.surfaceProvider = previewView.surfaceProvider
                    }
                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                    analysis.setAnalyzer(executor) { image ->
                        try {
                            val plane = image.planes[0]
                            val buf = plane.buffer
                            val luma = ByteArray(buf.remaining())
                            buf.get(luma)
                            val decoded = QrCodec.decodeYuv(luma, image.width, image.height, plane.rowStride)
                            if (decoded != null) {
                                previewView.post { onDecoded(decoded) }
                            }
                        } catch (_: Exception) {
                        } finally {
                            image.close()
                        }
                    }
                    camProvider.unbindAll()
                    camProvider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis
                    )
                } catch (e: Exception) {
                    onCameraUnavailable("Camera unavailable · ${e.javaClass.simpleName}")
                }
            },
            ContextCompat.getMainExecutor(context)
        )
        onDispose {
            runCatching { provider?.unbindAll() }
            executor.shutdown()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(240.dp)
            .clip(RoundedCornerShape(18.dp))
            .background(VoidBg)
            .border(1.dp, Signal.copy(alpha = 0.45f), RoundedCornerShape(18.dp))
    ) {
        AndroidView(
            factory = { previewView },
            modifier = Modifier.fillMaxSize()
        )
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .background(VoidBg.copy(alpha = 0.72f))
                .padding(10.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = "Point camera at a Centrium QR code",
                color = InkPrimary,
                fontSize = 12.sp
            )
        }
    }
}
