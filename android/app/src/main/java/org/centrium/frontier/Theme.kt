package org.centrium.frontier

import android.content.ClipData
import android.content.ClipboardManager
import android.provider.Settings
import androidx.compose.animation.core.FastOutSlowInEasing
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
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.draggable
import androidx.compose.foundation.gestures.rememberDraggableState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs
import kotlin.math.roundToInt

internal val VoidBg = Color(0xFF07090D)
internal val Surface1 = Color(0xFF0E1219)
internal val Surface2 = Color(0xFF151B25)
internal val Surface3 = Color(0xFF1C2432)
internal val Hairline = Color(0xFF222C3C)
internal val HairlineBright = Color(0xFF324158)

internal val Signal = Color(0xFF2EE6B8)
internal val SignalDim = Color(0xFF0E2C26)
internal val Ice = Color(0xFF7CB2FF)
internal val IceDim = Color(0xFF12233B)
internal val Gold = Color(0xFFF5B856)
internal val GoldDim = Color(0xFF2B2010)
internal val Crimson = Color(0xFFFF6B7A)
internal val CrimsonDim = Color(0xFF33151B)

internal val InkPrimary = Color(0xFFF4F7FB)
internal val InkSecondary = Color(0xFF94A3B8)
internal val InkTertiary = Color(0xFF64748B)

private val CentriumColors = darkColorScheme(
    primary = Signal,
    onPrimary = Color(0xFF041A15),
    secondary = Ice,
    onSecondary = Color(0xFF07162B),
    background = VoidBg,
    onBackground = InkPrimary,
    surface = Surface1,
    onSurface = InkPrimary,
    surfaceVariant = Surface2,
    onSurfaceVariant = InkSecondary,
    outline = Hairline,
    outlineVariant = HairlineBright,
    error = Crimson,
    onError = Color(0xFF2B070D),
    secondaryContainer = SignalDim,
    onSecondaryContainer = Signal
)

private val CentriumTypography = Typography(
    headlineLarge = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 32.sp,
        lineHeight = 38.sp,
        letterSpacing = (-0.8).sp
    ),
    headlineMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.5).sp
    ),
    headlineSmall = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 21.sp,
        lineHeight = 27.sp,
        letterSpacing = (-0.35).sp
    ),
    titleLarge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.25).sp
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.5.sp,
        lineHeight = 21.sp,
        letterSpacing = (-0.15).sp
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    bodySmall = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 12.5.sp,
        lineHeight = 18.sp
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 11.5.sp,
        lineHeight = 15.sp,
        letterSpacing = 0.4.sp
    ),
    labelSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 10.5.sp,
        lineHeight = 14.sp,
        letterSpacing = 0.6.sp
    )
)

@Composable
internal fun isSystemReduceMotion(): Boolean {
    val context = LocalContext.current
    return remember(context) {
        runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f
            ) == 0f
        }.getOrDefault(false)
    }
}

@Composable
internal fun CentriumTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = CentriumColors,
        typography = CentriumTypography,
        content = content
    )
}

@Composable
internal fun VaultCard(
    modifier: Modifier = Modifier,
    accentBorder: Color = Hairline,
    containerColor: Color = Surface1,
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = containerColor,
        border = BorderStroke(1.dp, accentBorder),
        tonalElevation = 0.dp
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            content = content
        )
    }
}

@Composable
internal fun Eyebrow(text: String, color: Color = InkSecondary) {
    Text(
        text = text.uppercase(),
        color = color,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.SemiBold,
        fontSize = 10.5.sp,
        letterSpacing = 1.2.sp
    )
}

@Composable
internal fun Head(title: String, subtitle: String? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.headlineMedium,
            color = InkPrimary
        )
        if (subtitle != null) {
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = InkSecondary
            )
        }
    }
}

@Composable
internal fun Hint(text: String, color: Color = InkSecondary) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        lineHeight = 18.sp,
        color = color
    )
}

internal enum class PillShape { CHECK, WARN, ALERT, INFO, NEUTRAL }

@Composable
internal fun StatusPill(
    text: String,
    color: Color = Signal,
    modifier: Modifier = Modifier,
    shape: PillShape = when (color) {
        Signal -> PillShape.CHECK
        Gold -> PillShape.WARN
        Crimson -> PillShape.ALERT
        Ice -> PillShape.INFO
        else -> PillShape.NEUTRAL
    }
) {
    Row(
        modifier = modifier
            .clip(CircleShape)
            .background(color.copy(alpha = 0.11f))
            .border(1.dp, color.copy(alpha = 0.30f), CircleShape)
            .padding(horizontal = 10.dp, vertical = 5.dp)
            .semantics(mergeDescendants = true) {
                contentDescription = text
            },
        verticalAlignment = Alignment.CenterVertically
    ) {
        Canvas(modifier = Modifier.size(11.dp)) {
            val w = size.width
            val stroke = 1.4.dp.toPx()
            when (shape) {
                PillShape.CHECK -> {
                    drawCircle(color = color.copy(alpha = 0.25f))
                    drawLine(color, Offset(w * 0.22f, w * 0.54f), Offset(w * 0.44f, w * 0.74f), stroke, StrokeCap.Round)
                    drawLine(color, Offset(w * 0.44f, w * 0.74f), Offset(w * 0.80f, w * 0.28f), stroke, StrokeCap.Round)
                }
                PillShape.WARN -> {
                    val p = Path().apply {
                        moveTo(w * 0.50f, w * 0.12f)
                        lineTo(w * 0.90f, w * 0.86f)
                        lineTo(w * 0.10f, w * 0.86f)
                        close()
                    }
                    drawPath(p, color = color, style = Stroke(stroke, join = StrokeJoin.Round))
                }
                PillShape.ALERT -> {
                    drawCircle(color = color.copy(alpha = 0.22f))
                    drawLine(color, Offset(w * 0.26f, w * 0.26f), Offset(w * 0.74f, w * 0.74f), stroke, StrokeCap.Round)
                    drawLine(color, Offset(w * 0.74f, w * 0.26f), Offset(w * 0.26f, w * 0.74f), stroke, StrokeCap.Round)
                }
                PillShape.INFO -> {
                    val p = Path().apply {
                        moveTo(w * 0.50f, w * 0.10f)
                        lineTo(w * 0.90f, w * 0.50f)
                        lineTo(w * 0.50f, w * 0.90f)
                        lineTo(w * 0.10f, w * 0.50f)
                        close()
                    }
                    drawPath(p, color = color.copy(alpha = 0.30f))
                    drawPath(p, color = color, style = Stroke(stroke, join = StrokeJoin.Round))
                }
                PillShape.NEUTRAL -> {
                    drawCircle(color = color, radius = w * 0.30f, style = Stroke(stroke))
                }
            }
        }
        Spacer(Modifier.width(7.dp))
        Text(
            text = text,
            color = color,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.4.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
internal fun MetricRow(name: String, value: String, tone: Color = InkPrimary, mono: Boolean = true) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = name,
            modifier = Modifier.weight(1f),
            color = InkSecondary,
            fontSize = 13.5.sp
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = value,
            color = tone,
            fontWeight = FontWeight.SemiBold,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            fontSize = 13.5.sp
        )
    }
}

@Composable
internal fun StatTile(
    label: String,
    value: String,
    tone: Color = InkPrimary,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(Surface2)
            .border(1.dp, Hairline, RoundedCornerShape(14.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Text(
            text = label.uppercase(),
            color = InkTertiary,
            fontFamily = FontFamily.Monospace,
            fontSize = 9.5.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.9.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = value,
            color = tone,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            fontSize = 14.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
internal fun PrimaryAction(
    text: String,
    enabled: Boolean = true,
    accent: Color = Signal,
    contentColor: Color = Color(0xFF041A15),
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        modifier = modifier
            .fillMaxWidth()
            .sizeIn(minWidth = 48.dp, minHeight = 50.dp),
        enabled = enabled,
        shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = accent,
            contentColor = contentColor,
            disabledContainerColor = Surface3,
            disabledContentColor = InkTertiary
        ),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Text(
            text = text,
            fontWeight = FontWeight.Bold,
            fontSize = 14.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
internal fun SecondaryAction(
    text: String,
    enabled: Boolean = true,
    accentBorder: Color = HairlineBright,
    textColor: Color = InkPrimary,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier
            .fillMaxWidth()
            .sizeIn(minWidth = 48.dp, minHeight = 48.dp),
        enabled = enabled,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, if (enabled) accentBorder else Hairline),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = Surface2,
            contentColor = textColor,
            disabledContainerColor = Surface1,
            disabledContentColor = InkTertiary
        ),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 11.dp)
    ) {
        Text(
            text = text,
            fontWeight = FontWeight.SemiBold,
            fontSize = 14.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
internal fun SegmentedControl(
    options: List<String>,
    selected: Int,
    modifier: Modifier = Modifier,
    tagPrefix: String = "segment",
    onSelect: (Int) -> Unit
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(Surface1)
            .border(1.dp, Hairline, RoundedCornerShape(14.dp))
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        options.forEachIndexed { index, label ->
            val active = index == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (active) Surface3 else Color.Transparent)
                    .border(
                        width = 1.dp,
                        color = if (active) Signal.copy(alpha = 0.45f) else Color.Transparent,
                        shape = RoundedCornerShape(10.dp)
                    )
                    .semantics {
                        this.selected = active
                        this.role = Role.Tab
                    }
                    .testTag("${tagPrefix}_$index")
                    .clickable { onSelect(index) }
                    .padding(vertical = 8.dp, horizontal = 6.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    color = if (active) Signal else InkSecondary,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                    fontSize = 12.5.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
internal fun HashBox(label: String, data: String) {
    val ctx = LocalContext.current
    var copied by remember(data) { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                modifier = Modifier.weight(1f),
                fontWeight = FontWeight.Medium,
                fontSize = 13.5.sp,
                color = InkPrimary
            )
            Box(
                modifier = Modifier
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .clip(CircleShape)
                    .clickable {
                        ctx.getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText(label, data))
                        copied = true
                    }
                    .semantics {
                        contentDescription = if (copied) "$label copied" else "Copy $label"
                        role = Role.Button
                    },
                contentAlignment = Alignment.Center
            ) {
                Box(
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(if (copied) SignalDim else Surface2)
                        .border(
                            1.dp,
                            if (copied) Signal.copy(alpha = 0.5f) else HairlineBright,
                            CircleShape
                        )
                        .padding(horizontal = 12.dp, vertical = 5.dp)
                ) {
                    Text(
                        text = if (copied) "Copied" else "Copy",
                        color = if (copied) Signal else Ice,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(Surface2)
                .border(1.dp, Hairline, RoundedCornerShape(12.dp))
                .padding(horizontal = 12.dp, vertical = 10.dp)
        ) {
            SelectionContainer {
                Text(
                    text = data,
                    color = Ice,
                    fontSize = 11.5.sp,
                    lineHeight = 17.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

@Composable
internal fun VaultField(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    lines: Int = 1,
    placeholder: String = ""
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        modifier = modifier.fillMaxWidth(),
        label = { Text(label, fontSize = 12.5.sp) },
        placeholder = if (placeholder.isNotEmpty()) {
            { Text(placeholder, color = InkTertiary, fontSize = 12.5.sp) }
        } else null,
        textStyle = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = 13.sp,
            color = InkPrimary
        ),
        singleLine = lines == 1,
        minLines = lines,
        shape = RoundedCornerShape(14.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = Surface2,
            unfocusedContainerColor = Surface2,
            focusedBorderColor = Signal,
            unfocusedBorderColor = Hairline,
            focusedLabelColor = Signal,
            unfocusedLabelColor = InkSecondary,
            cursorColor = Signal
        )
    )
}

@Composable
internal fun VaultDialog(
    title: String,
    text: String,
    ok: String,
    destructive: Boolean = false,
    dismiss: () -> Unit,
    accept: () -> Unit
) {
    AlertDialog(
        onDismissRequest = dismiss,
        containerColor = Surface1,
        titleContentColor = InkPrimary,
        textContentColor = InkSecondary,
        shape = RoundedCornerShape(22.dp),
        title = {
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge,
                color = InkPrimary
            )
        },
        text = {
            Text(
                text = text,
                modifier = Modifier.verticalScroll(rememberScrollState()),
                style = MaterialTheme.typography.bodySmall,
                lineHeight = 19.sp,
                color = InkSecondary
            )
        },
        confirmButton = {
            Button(
                onClick = { dismiss(); accept() },
                modifier = Modifier
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .testTag("dialog_confirm"),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (destructive) Crimson else Signal,
                    contentColor = if (destructive) InkPrimary else Color(0xFF041A15)
                )
            ) {
                Text(ok, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(
                onClick = dismiss,
                modifier = Modifier
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .testTag("dialog_dismiss")
            ) {
                Text("Back", color = InkSecondary)
            }
        }
    )
}

@Composable
internal fun ReserveSplitBar(paid: Long, refunded: Long, locked: Long, total: Long) {
    val safeTotal = total.coerceAtLeast(1L).toDouble()
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(10.dp)
                .semantics {
                    contentDescription = "${paid.crx()} paid, ${refunded.crx()} refunded, ${locked.crx()} locked"
                }
        ) {
            drawRoundRect(
                color = Surface3,
                topLeft = Offset.Zero,
                size = size,
                cornerRadius = CornerRadius(size.height / 2f)
            )
            val segments = listOf(paid to Signal, refunded to Ice, locked to Gold).filter { it.first > 0L }
            val gap = if (segments.size > 1) 2.5.dp.toPx() else 0f
            val usable = (size.width - gap * (segments.size - 1)).coerceAtLeast(0f)
            var x = 0f
            segments.forEachIndexed { idx, (amount, color) ->
                val w = (usable * (amount.toDouble() / safeTotal).toFloat()).coerceAtLeast(4.dp.toPx())
                drawRoundRect(
                    color = color,
                    topLeft = Offset(x, 0f),
                    size = Size(w.coerceAtMost(size.width - x), size.height),
                    cornerRadius = CornerRadius(size.height / 2f)
                )
                x += w + if (idx < segments.lastIndex) gap else 0f
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            SplitLegendChip("Paid", "${paid.crx()} CRX", Signal, Modifier.weight(1f))
            SplitLegendChip("Refunded", "${refunded.crx()} CRX", Ice, Modifier.weight(1f))
            SplitLegendChip("Locked", "${locked.crx()} CRX", Gold, Modifier.weight(1f))
        }
    }
}

@Composable
private fun SplitLegendChip(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(Surface2)
            .border(1.dp, Hairline, RoundedCornerShape(12.dp))
            .padding(horizontal = 9.dp, vertical = 7.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(6.dp).background(color, CircleShape))
            Spacer(Modifier.width(5.dp))
            Text(label, color = InkSecondary, fontSize = 10.5.sp)
        }
        Text(
            text = value,
            color = InkPrimary,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.SemiBold,
            fontSize = 11.5.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
internal fun BannerNotice(
    text: String,
    isError: Boolean,
    isBusy: Boolean,
    onDismiss: () -> Unit
) {
    val accent = when {
        isError -> Crimson
        isBusy -> Ice
        else -> Signal
    }
    val bg = when {
        isError -> CrimsonDim
        isBusy -> IceDim
        else -> SignalDim
    }
    val dismissThresholdPx = with(LocalDensity.current) { 96.dp.toPx() }
    var dragOffset by remember(text, isBusy) { mutableFloatStateOf(0f) }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("banner_notice")
            .offset { IntOffset(dragOffset.roundToInt(), 0) }
            .then(
                if (!isBusy) {
                    Modifier.draggable(
                        orientation = Orientation.Horizontal,
                        state = rememberDraggableState { delta -> dragOffset += delta },
                        onDragStopped = {
                            if (abs(dragOffset) >= dismissThresholdPx) onDismiss()
                            else dragOffset = 0f
                        }
                    )
                } else Modifier
            )
            .background(bg)
            .padding(horizontal = 16.dp, vertical = 6.dp)
            .semantics(mergeDescendants = true) {
                contentDescription = if (isError) "Error: $text" else text
            },
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .width(3.dp)
                .height(22.dp)
                .clip(CircleShape)
                .background(accent)
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = text,
            modifier = Modifier.weight(1f),
            color = if (isError) Crimson else InkPrimary,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium
        )
        if (!isBusy) {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .testTag("banner_dismiss"),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text("Dismiss", color = accent, fontWeight = FontWeight.Bold, fontSize = 12.sp)
            }
        }
    }
}

@Composable
internal fun CheckBadgeItem(text: String) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp)
    ) {
        Canvas(Modifier.size(18.dp)) {
            drawCircle(color = Signal.copy(alpha = 0.16f))
            drawCircle(color = Signal.copy(alpha = 0.45f), style = Stroke(1.dp.toPx()))
            val w = size.width
            drawLine(Signal, Offset(w * 0.28f, w * 0.52f), Offset(w * 0.45f, w * 0.68f), 1.8.dp.toPx(), StrokeCap.Round)
            drawLine(Signal, Offset(w * 0.45f, w * 0.68f), Offset(w * 0.73f, w * 0.34f), 1.8.dp.toPx(), StrokeCap.Round)
        }
        Text(text, color = InkPrimary, fontSize = 12.5.sp)
    }
}

@Composable
internal fun WalletSkeleton(reduceMotion: Boolean, modifier: Modifier = Modifier) {
    val systemReduce = isSystemReduceMotion()
    val alpha = if (reduceMotion || systemReduce) {
        0.55f
    } else {
        val inf = rememberInfiniteTransition(label = "skeleton")
        inf.animateFloat(
            initialValue = 0.32f,
            targetValue = 0.72f,
            animationSpec = infiniteRepeatable(
                animation = tween(900, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "skeletonAlpha"
        ).value
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag("wallet_skeleton")
            .semantics { contentDescription = "Loading wallet vault" },
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        VaultCard(containerColor = Surface1, accentBorder = Hairline) {
            Box(
                Modifier
                    .width(120.dp)
                    .height(22.dp)
                    .clip(CircleShape)
                    .background(Surface3.copy(alpha = alpha))
            )
            Box(
                Modifier
                    .fillMaxWidth(0.65f)
                    .height(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(Surface3.copy(alpha = alpha))
            )
            Box(
                Modifier
                    .fillMaxWidth(0.88f)
                    .height(16.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(Surface2.copy(alpha = alpha))
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            repeat(4) {
                Box(
                    Modifier
                        .weight(1f)
                        .height(54.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(Surface2.copy(alpha = alpha))
                )
            }
        }
        VaultCard {
            Box(
                Modifier
                    .width(140.dp)
                    .height(16.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(Surface3.copy(alpha = alpha))
            )
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(Surface2.copy(alpha = alpha))
            )
        }
    }
}

@Composable
internal fun EmptyStateCard(
    title: String,
    body: String,
    modifier: Modifier = Modifier,
    eyebrow: String = "Nothing here yet",
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null
) {
    VaultCard(modifier = modifier, accentBorder = Hairline) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(Surface2)
                    .border(1.dp, HairlineBright, RoundedCornerShape(12.dp)),
                contentAlignment = Alignment.Center
            ) {
                Canvas(Modifier.size(20.dp)) {
                    val w = size.width
                    drawCircle(Ice.copy(alpha = 0.7f), radius = w * 0.34f, style = Stroke(1.8.dp.toPx()))
                    drawLine(Ice.copy(alpha = 0.7f), Offset(w * 0.25f, w * 0.50f), Offset(w * 0.75f, w * 0.50f), 1.6.dp.toPx(), StrokeCap.Round)
                }
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Eyebrow(eyebrow, Ice)
                Text(title, style = MaterialTheme.typography.titleMedium, color = InkPrimary)
            }
        }
        Hint(body, InkSecondary)
        if (actionLabel != null && onAction != null) {
            SecondaryAction(actionLabel, onClick = onAction)
        }
    }
}

internal enum class UiErrorAction {
    PASTE_QR,
    GRANT_BLUETOOTH,
    CHECK_RPC,
    RETRY_SYNC,
    OPEN_PROOF,
    OPEN_PAY,
    OPEN_ACTIVITY,
    OPEN_PLANS,
    OPEN_LOG,
    OPEN_RECOVERY,
    DISMISS
}

internal data class UiErrorGuidance(
    val title: String,
    val detail: String,
    val actionLabel: String,
    val action: UiErrorAction,
    val tone: Color = Crimson
)

internal fun mapActionableError(raw: String): UiErrorGuidance = when {
    raw.contains("Camera unavailable", ignoreCase = true) ||
        raw.contains("Camera permission", ignoreCase = true) -> UiErrorGuidance(
        title = "Camera unavailable",
        detail = "Live camera scanning could not start. Paste a QR JSON payload or import a file instead.",
        actionLabel = "Paste QR or import",
        action = UiErrorAction.PASTE_QR,
        tone = Gold
    )
    raw.contains("Allow nearby devices", ignoreCase = true) ||
        raw.contains("Bluetooth permission", ignoreCase = true) ||
        raw.contains("Turn on Bluetooth", ignoreCase = true) -> UiErrorGuidance(
        title = "Bluetooth permission needed",
        detail = raw,
        actionLabel = "Check Bluetooth & Pay",
        action = UiErrorAction.GRANT_BLUETOOTH,
        tone = Gold
    )
    raw.contains("Wrong network", ignoreCase = true) -> UiErrorGuidance(
        title = "Wrong network",
        detail = "This code or node belongs to a different chain ID than your wallet.",
        actionLabel = "Check RPC settings",
        action = UiErrorAction.CHECK_RPC
    )
    raw.contains("Unsupported code", ignoreCase = true) ||
        raw.contains("Trusted pin must be exchanged separately", ignoreCase = true) ||
        raw.contains("Tampered plan payload", ignoreCase = true) ||
        raw.contains("Duplicate participant address", ignoreCase = true) -> UiErrorGuidance(
        title = raw.substringBefore("·").trim().ifEmpty { "Unsupported code" },
        detail = raw,
        actionLabel = "Try another code",
        action = UiErrorAction.PASTE_QR
    )
    raw.contains("Check amount", ignoreCase = true) ||
        raw.contains("nine decimal", ignoreCase = true) -> UiErrorGuidance(
        title = "Check amount",
        detail = "Enter a valid CRX amount within the plan's 0.001–1,000 CRX reserve limits.",
        actionLabel = "Review input",
        action = UiErrorAction.DISMISS,
        tone = Gold
    )
    raw.contains("Last synced at", ignoreCase = true) ||
        raw.contains("RPC behind saved height", ignoreCase = true) -> UiErrorGuidance(
        title = "Node response behind saved height",
        detail = "$raw. Never trust a regressive node response; verify your RPC endpoint and retry sync.",
        actionLabel = "Retry sync",
        action = UiErrorAction.RETRY_SYNC,
        tone = Gold
    )
    raw.contains("Proof unavailable", ignoreCase = true) -> UiErrorGuidance(
        title = "Proof unavailable",
        detail = "The RPC node did not return a CFW1 proof for this plan. Import a saved .cfw receipt offline.",
        actionLabel = "Verify .cfw offline",
        action = UiErrorAction.OPEN_PROOF,
        tone = Gold
    )
    raw.contains("Delivery uncertain", ignoreCase = true) -> UiErrorGuidance(
        title = "Delivery uncertain",
        detail = "The outbound BLE packet is saved, but no signed CFA1 ACK was received. Retry with the same recipient.",
        actionLabel = "Retry same recipient",
        action = UiErrorAction.OPEN_PAY,
        tone = Gold
    )
    raw.contains("Already received", ignoreCase = true) -> UiErrorGuidance(
        title = "Already received",
        detail = "A receipt for this plan slot is already saved on this device.",
        actionLabel = "View activity",
        action = UiErrorAction.OPEN_ACTIVITY,
        tone = Ice
    )
    raw.contains("Fee required", ignoreCase = true) ||
        raw.contains("insufficient CRX", ignoreCase = true) -> UiErrorGuidance(
        title = "Fee required",
        detail = "Ensure your available balance covers the plan reserve and L1 base transaction fees.",
        actionLabel = "Sync balance",
        action = UiErrorAction.RETRY_SYNC,
        tone = Gold
    )
    raw.contains("Account frozen", ignoreCase = true) -> UiErrorGuidance(
        title = "Account frozen",
        detail = "This account is marked frozen on L1. New plan openings and bindings are blocked.",
        actionLabel = "Sync status",
        action = UiErrorAction.RETRY_SYNC
    )
    raw.contains("Check previous transfer", ignoreCase = true) ||
        raw.contains("Sync the previous transaction", ignoreCase = true) -> UiErrorGuidance(
        title = "Check previous transfer",
        detail = "A signed transaction is still awaiting confirmation in your outbox.",
        actionLabel = "Sync now",
        action = UiErrorAction.RETRY_SYNC,
        tone = Gold
    )
    raw.contains("Too late to submit", ignoreCase = true) -> UiErrorGuidance(
        title = "Too late to submit",
        detail = "Inclusion requires at least one remaining block before closing height H. Check already-included paths and final snapshot at H.",
        actionLabel = "Inspect plan",
        action = UiErrorAction.OPEN_PLANS,
        tone = Gold
    )
    raw.contains("Order mismatch", ignoreCase = true) -> UiErrorGuidance(
        title = "Order mismatch",
        detail = raw,
        actionLabel = "Check order details",
        action = UiErrorAction.DISMISS
    )
    raw.contains("Invalid proof", ignoreCase = true) -> UiErrorGuidance(
        title = "Invalid proof",
        detail = raw,
        actionLabel = "Choose another .cfw",
        action = UiErrorAction.OPEN_PROOF
    )
    raw.contains("Storage error", ignoreCase = true) ||
        raw.contains("journal", ignoreCase = true) ||
        raw.contains("AEADBadTag", ignoreCase = true) -> UiErrorGuidance(
        title = "Storage error",
        detail = "$raw. Keep app files intact and inspect logs before taking action.",
        actionLabel = "Keep files & inspect",
        action = UiErrorAction.OPEN_LOG
    )
    raw.contains("Key unavailable", ignoreCase = true) ||
        raw.contains("Device key changed", ignoreCase = true) ||
        raw.contains("No signing key", ignoreCase = true) ||
        raw.contains("HMAC key missing", ignoreCase = true) ||
        raw.contains("AES key missing", ignoreCase = true) -> UiErrorGuidance(
        title = "Key unavailable",
        detail = "$raw. Review the Recovery Readiness guide to preserve files and check settled receipts.",
        actionLabel = "Recovery guide",
        action = UiErrorAction.OPEN_RECOVERY
    )
    else -> UiErrorGuidance(
        title = "Action needed",
        detail = raw,
        actionLabel = "Dismiss",
        action = UiErrorAction.DISMISS
    )
}

@Composable
internal fun ErrorStateCard(
    guidance: UiErrorGuidance,
    modifier: Modifier = Modifier,
    onAction: (UiErrorAction) -> Unit,
    onDismiss: (() -> Unit)? = null
) {
    val bg = if (guidance.tone == Gold) GoldDim else CrimsonDim
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .testTag("error_state_card"),
        shape = RoundedCornerShape(18.dp),
        color = bg,
        border = BorderStroke(1.dp, guidance.tone.copy(alpha = 0.45f))
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                StatusPill(
                    text = guidance.title,
                    color = guidance.tone,
                    shape = if (guidance.tone == Gold) PillShape.WARN else PillShape.ALERT
                )
                Spacer(Modifier.weight(1f))
                if (onDismiss != null) {
                    TextButton(
                        onClick = onDismiss,
                        modifier = Modifier.sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    ) {
                        Text("Close", color = InkSecondary, fontSize = 12.sp)
                    }
                }
            }
            Text(
                text = guidance.detail,
                style = MaterialTheme.typography.bodySmall,
                color = InkPrimary,
                lineHeight = 18.sp
            )
            SecondaryAction(
                text = guidance.actionLabel,
                accentBorder = guidance.tone.copy(alpha = 0.55f),
                textColor = guidance.tone,
                onClick = { onAction(guidance.action) }
            )
        }
    }
}

@Composable
internal fun ActionableErrorBanner(
    rawError: String,
    modifier: Modifier = Modifier,
    onAction: (UiErrorAction) -> Unit,
    onDismiss: () -> Unit
) {
    val guidance = remember(rawError) { mapActionableError(rawError) }
    ErrorStateCard(
        guidance = guidance,
        modifier = modifier,
        onAction = onAction,
        onDismiss = onDismiss
    )
}
