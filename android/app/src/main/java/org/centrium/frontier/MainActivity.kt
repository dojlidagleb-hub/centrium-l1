package org.centrium.frontier

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

class MainActivity : ComponentActivity() {
    private val model: WalletModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val bars = SystemBarStyle.dark(0xFF0C111A.toInt())
        enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
        setContent { Centrium(model) }
    }

    override fun onStop() {
        if (!isChangingConfigurations) model.radio.stop()
        super.onStop()
    }
}

internal val Ink = Color(0xFF0C111A)
internal val Panel = Color(0xFF151E2B)
internal val Line = Color(0xFF2C394B)
internal val Mint = Color(0xFF66E2C2)
internal val Sky = Color(0xFFA8C3FF)
internal val Amber = Color(0xFFFFCF87)
internal val Muted = Color(0xFFA8B7CA)
internal val Light = Color(0xFFF2F6FC)
internal val Coral = Color(0xFFFFA59F)
private val theme = darkColorScheme(
    primary = Mint, onPrimary = Color(0xFF002D24), secondary = Sky, background = Ink,
    surface = Panel, onSurface = Light, onBackground = Light, outline = Line, error = Coral,
    secondaryContainer = Color(0xFF203D40), onSecondaryContainer = Mint, onSurfaceVariant = Muted
)

private enum class Page(val label: String) {
    HOME("Wallet"), PLAN("Plans"), RADIO("Pay"), PROOF("Proof"), LOG("Log")
}

@Composable
private fun Centrium(model: WalletModel) = MaterialTheme(colorScheme = theme) {
    val screen by model.state.collectAsState()
    val radio by model.radio.status.collectAsState()
    var page by rememberSaveable { mutableStateOf(Page.HOME) }
    val wallet = screen.installation?.wallet
    BackHandler(enabled = page != Page.HOME) {
        if (page == Page.PROOF && screen.proof != null) model.clearProof() else page = Page.HOME
    }
    val exportReg = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) {
        if (it != null) model.export(it, false)
    }
    val exportLog = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) {
        if (it != null) model.export(it, true)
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

    Scaffold(
        modifier = Modifier.imePadding(),
        containerColor = Ink,
        topBar = {
            Column(Modifier.fillMaxWidth().statusBarsPadding()) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Image(painterResource(R.drawable.ic_frontier), null, Modifier.size(36.dp))
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Centrium", fontWeight = FontWeight.Bold, fontSize = 19.sp)
                        Text("FRONTIER  /  TESTNET" + (wallet?.let { "  ${it.identity.chain}" } ?: ""),
                            style = MaterialTheme.typography.labelSmall, color = Sky, letterSpacing = 1.sp)
                    }
                    if (wallet != null) {
                        TextButton(onClick = model::sync, enabled = screen.busy == null && !radio.running) {
                            Text("Sync")
                        }
                    }
                }
                if (screen.busy != null) LinearProgressIndicator(Modifier.fillMaxWidth())
                if (screen.notice.isNotEmpty() || screen.busy != null) {
                    Surface(color = if (screen.error) Color(0xFF382327) else Color(0xFF162933)) {
                        Row(Modifier.fillMaxWidth().padding(start = 18.dp, end = 6.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Text(screen.busy ?: screen.notice, Modifier.weight(1f).padding(vertical = 10.dp),
                                color = if (screen.error) Coral else Light, style = MaterialTheme.typography.bodySmall)
                            if (screen.busy == null) TextButton(onClick = model::dismiss) { Text("OK") }
                        }
                    }
                }
            }
        },
        bottomBar = {
            NavigationBar(containerColor = Color(0xFF101823), tonalElevation = 0.dp) {
                Page.entries.forEach { option ->
                    val active = option == page
                    NavigationBarItem(
                        selected = active, onClick = { page = option },
                        icon = { NavGlyph(option, if (active) Mint else Muted) },
                        label = { Text(option.label, maxLines = 1) },
                        colors = NavigationBarItemDefaults.colors(selectedTextColor = Mint, unselectedTextColor = Muted)
                    )
                }
            }
        }
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
            val width = Modifier.widthIn(max = 640.dp).fillMaxSize().padding(horizontal = 18.dp)
            if (page == Page.LOG) {
                ProtocolInspector(width, screen.busy == null) { exportLog.launch("centrium-inspector.txt") }
            } else key(page) {
                val scroll = rememberScrollState()
                LaunchedEffect(page, screen.proof?.witness?.block) {
                    if (page == Page.PROOF) scroll.scrollTo(0)
                }
                Column(width.verticalScroll(scroll).padding(top = 12.dp, bottom = 36.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    if (page == Page.PROOF) {
                        ProofPage(model, screen, screen.busy == null && !radio.running)
                    } else if (screen.installation == null || screen.view == null) {
                        if (screen.busy == null) Welcome(model, page.label) {
                            page = Page.PROOF
                            model.showSample(true)
                        }
                    } else {
                        val installation = requireNotNull(screen.installation)
                        val view = requireNotNull(screen.view)
                        val enabled = screen.busy == null && !radio.running
                        if (radio.running && page != Page.RADIO) {
                            PanelBox {
                                Text(radio.text, color = Mint)
                                TextButton(onClick = { page = Page.RADIO }) { Text("Back to Bluetooth") }
                            }
                        }
                        when (page) {
                            Page.HOME -> Home(view, installation, enabled, model,
                                { exportReg.launch("centrium-registration.hex") }, { page = Page.PLAN })
                            Page.PLAN -> Plans(view, installation.wallet.identity, enabled, model) { page = Page.RADIO }
                            Page.RADIO -> ExchangePage(view, installation.wallet.identity, radio, enabled,
                                { page = Page.PLAN }, model.radio::stop, exchange)
                            Page.LOG, Page.PROOF -> Unit
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun NavGlyph(page: Page, color: Color) {
    Canvas(Modifier.size(23.dp)) {
        val w = size.width
        val s = w * 0.075f
        fun p(x: Float, y: Float) = Offset(w * x, w * y)
        fun line(x: Float, y: Float, a: Float, b: Float) = drawLine(color, p(x, y), p(a, b), s, StrokeCap.Round)
        when (page) {
            Page.HOME -> {
                drawRoundRect(color, p(.08f, .22f), Size(.84f*w, .61f*w),
                    androidx.compose.ui.geometry.CornerRadius(.1f*w), style = Stroke(s))
                line(.15f,.22f,.64f,.08f)
                drawCircle(color, s, p(.72f, .52f))
            }
            Page.PLAN -> {
                line(.21f,.26f,.73f,.5f)
                line(.21f,.74f,.73f,.5f)
                for ((x,y) in listOf(.2f to .25f, .2f to .75f, .78f to .5f)) drawCircle(color, .125f*w, p(x,y))
            }
            Page.RADIO -> {
                line(.1f,.32f,.86f,.32f)
                line(.68f,.13f,.87f,.32f)
                line(.9f,.68f,.14f,.68f)
                line(.13f,.68f,.32f,.87f)
            }
            Page.PROOF -> {
                line(.5f,.07f,.88f,.22f)
                line(.88f,.22f,.82f,.65f)
                line(.82f,.65f,.5f,.94f)
                line(.5f,.94f,.18f,.65f)
                line(.18f,.65f,.12f,.22f)
                line(.12f,.22f,.5f,.07f)
                line(.32f,.47f,.46f,.61f)
                line(.46f,.61f,.68f,.35f)
            }
            Page.LOG -> for (i in 0..2) {
                val y = .2f + i*.3f
                drawCircle(color, s*.78f, p(.13f,y))
                line(.34f,y,.9f,y)
            }
        }
    }
}

@Composable
internal fun PanelBox(modifier: Modifier = Modifier, transparent: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.fillMaxWidth().background(if (transparent) Color.Transparent else Panel, RoundedCornerShape(22.dp)).padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(11.dp), content = content)
}

@Composable
internal fun Head(text: String) = Text(text, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)

@Composable
internal fun Hint(text: String, color: Color = Muted) =
    Text(text, style = MaterialTheme.typography.bodySmall, lineHeight = 19.sp, color = color)

@Composable
internal fun Metric(name: String, value: String, tone: Color = Light) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(name, Modifier.weight(1f), color = Muted, fontSize = 14.sp)
        Text(value, color = tone, fontWeight = FontWeight.Medium, fontSize = 14.sp)
    }
}

@Composable
internal fun Status(text: String, color: Color = Mint) {
    Row(Modifier.background(color.copy(alpha = .09f), CircleShape).padding(horizontal = 11.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(6.dp).background(color, CircleShape))
        Spacer(Modifier.width(7.dp))
        Text(text, color = color, style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
internal fun Action(text: String, enabled: Boolean = true, onClick: () -> Unit) {
    Button(onClick, modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp), enabled = enabled,
        shape = RoundedCornerShape(15.dp)) { Text(text, fontWeight = FontWeight.SemiBold) }
}

@Composable
internal fun CopyValue(label: String, data: String) {
    val ctx = LocalContext.current
    var copied by remember(data) { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f), fontWeight = FontWeight.Medium)
        TextButton(onClick = {
            ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(label, data))
            copied = true
        }) { Text(if (copied) "Copied" else "Copy") }
    }
    SelectionContainer {
        Text(data, color = Sky, fontSize = 13.sp, lineHeight = 19.sp, fontFamily = FontFamily.Monospace)
    }
}

@Composable
internal fun Field(label: String, value: String, onChange: (String) -> Unit, lines: Int = 1) {
    OutlinedTextField(value, onChange, modifier = Modifier.fillMaxWidth(), label = { Text(label) },
        singleLine = lines == 1, minLines = lines, shape = RoundedCornerShape(14.dp))
}

@Composable
internal fun Confirm(title: String, text: String, ok: String, dismiss: () -> Unit, accept: () -> Unit) {
    AlertDialog(onDismissRequest = dismiss, title = { Text(title) },
        text = { Text(text, Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = { TextButton(onClick = { dismiss(); accept() }) { Text(ok) } },
        dismissButton = { TextButton(onClick = dismiss) { Text("Back") } })
}

@Composable
private fun ProtocolInspector(modifier: Modifier, enabled: Boolean, export: () -> Unit) {
    val events by Inspector.events.collectAsState()
    Column(modifier.padding(top = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Head("Protocol Inspector")
        Hint("${events.size} of 512 events · milliseconds since launch. Key material and packet contents are omitted.")
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = export, enabled = enabled && events.isNotEmpty()) { Text("Export .txt") }
            TextButton(onClick = Inspector::clear) { Text("Clear") }
        }
        if (events.isEmpty()) Hint("Bluetooth events, key operations and sync results will appear here.")
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            items(events.asReversed(), key = { it.seq }) { e ->
                val color = when (e.stage) {
                    "ERROR", "RETRY" -> Coral
                    "ATT", "RX", "TX", "READ", "BLE", "MTU" -> Sky
                    "SIGN", "HMAC", "VERIFY", "P256", "CRC", "ATTEST" -> Mint
                    else -> Amber
                }
                Column(Modifier.fillMaxWidth().background(Panel).padding(10.dp)) {
                    Row {
                        Text(e.stage, color = color, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        Spacer(Modifier.weight(1f))
                        Text("+${e.millis} ms  ·  #${e.seq}", fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp, color = Muted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Text(e.detail, fontSize = 13.sp, lineHeight = 18.sp)
                }
            }
        }
    }
}
