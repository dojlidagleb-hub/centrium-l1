package org.centrium.frontier

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private fun stamp(ms: Long) = DateTimeFormatter.ofPattern("dd.MM.yyyy · HH:mm").withZone(ZoneId.systemDefault())
    .format(Instant.ofEpochMilli(ms))

private fun String.shortId() = take(8) + "…" + takeLast(6)

@Composable
private fun Hero(heading: String, figure: String, foot: String) {
    Box(Modifier.fillMaxWidth().background(
        Brush.linearGradient(listOf(Color(0xFF143D40), Color(0xFF172E46), Color(0xFF172334))), RoundedCornerShape(24.dp)
    )) {
        Canvas(Modifier.matchParentSize()) {
            val center = Offset(size.width * .86f, size.height * .50f)
            for (i in 1..3) drawCircle(Mint.copy(alpha = .14f), i * 13.dp.toPx(), center, style = Stroke(1.dp.toPx()))
            drawCircle(Mint.copy(alpha = .65f), 3.dp.toPx(), center)
        }
        Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
            Text(heading, color = Mint, fontWeight = FontWeight.Medium, fontSize = 14.sp)
            Text(figure, fontWeight = FontWeight.SemiBold, fontSize = if (figure.length > 14) 25.sp else 32.sp,
                lineHeight = 38.sp, letterSpacing = (-.6).sp)
            Hint(foot, Light)
        }
    }
}

@Composable
internal fun Welcome(model: WalletModel) {
    var address by rememberSaveable { mutableStateOf(LOCAL_RPC) }
    var offline by rememberSaveable { mutableStateOf(false) }
    Hero("Офлайн-платежи", "Centrium Frontier", "Подготовьте план в сети. Обменивайтесь через Bluetooth и предъявляйте путь до срока.")
    PanelBox {
        Text("Новый кошелёк", style = MaterialTheme.typography.titleLarge)
        Hint("Только тестовые CRX. Ключи привязаны к этому устройству. Удаление приложения или его данных лишит вас доступа.", Amber)
        Field("Доверенный RPC", address, { address = it })
        Hint("При создании телефон передаст серверу цепочку сертификатов P-256. Сервер обращается к списку отзыва Google. Ключи остаются на телефоне.")
        Action("Проверить сеть и создать", address.isNotBlank()) { model.create(address, false) }
        OutlinedButton(onClick = { offline = true }, modifier = Modifier.fillMaxWidth()) { Text("Создать офлайн · сеть 1") }
    }
    Hint("Для локального стенда используйте adb reverse tcp:27700 tcp:27700. Удалённый RPC требует HTTPS. Высоту и финальность сообщает выбранный сервер.")
    if (offline) Confirm("Создать без проверки сервера?",
        "Сеть 1, базовая комиссия 0,000001 CRX. Независимой аттестации этого ключа при создании не будет. Регистрация и подготовка плана потребуют RPC.",
        "Создать", { offline = false }) { model.create(address.ifBlank { LOCAL_RPC }, true) }
}

@Composable
internal fun Home(view: WalletView, installation: Installation, enabled: Boolean, model: WalletModel,
    export: () -> Unit, plans: () -> Unit) {
    val profile = installation.wallet.identity
    val hw = installation.hardware
    val f = view.funds
    var endpoint by rememberSaveable(view.endpoint) { mutableStateOf(view.endpoint) }
    val human = if (f != null) "${f.available.crx()} CRX" else "Нет данных"
    Hero("Доступно", human, if (f == null) "Сверьте аккаунт после регистрации" else "Высота ${f.height}  ·  Заблокировано ${f.locked.crx()} CRX")
    if (view.pending != null) Status("Подача ${view.pending} · ждём блок", Amber)
    if (f?.frozen == true) Status("Счёт заморожен", Coral)
    if (f != null && !f.frozen) Action("Открыть планы", enabled, plans)
    PanelBox {
        CopyValue("Мой счёт", profile.policy.account.hex())
        if (f == null) Hint("Спонсор регистрирует этот файл через crx-wallet create-account --mobile-public и переводит тестовые CRX для комиссий. Затем нажмите «Сверить с L1».")
        OutlinedButton(onClick = export, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
            Text("Экспорт регистрации .hex")
        }
        Hint("Файл содержит публичную политику и доказательство владения. Восстановить кошелёк из него нельзя.")
    }
    PanelBox {
        Text("Защита ключей", style = MaterialTheme.typography.titleMedium)
        Metric("Подпись P-256", hw.p256)
        Metric("Открытия HMAC", hw.mac)
        Metric("Хранилище AES-GCM", hw.aes)
        HorizontalDivider(color = Line)
        val level = profile.attested
        Status(if (level == null) "Нет удалённой аттестации" else "RPC подтвердил $level при выпуске",
            if (level != null) Mint else Amber)
        Hint("${stamp(profile.created)} · P-256. Уровни выше получены из локального KeyInfo. Гибридная подпись и SLH-DSA программные.")
        if (level != null) Hint("Проверял ${profile.endpoint}. Результат описывает состояние при создании ключа.")
    }
    PanelBox {
        Text("Тестовая сеть ${profile.chain}", style = MaterialTheme.typography.titleMedium)
        Field("Доверенный RPC", endpoint, { endpoint = it })
        Metric("Базовая комиссия", "${profile.fee.crx()} CRX")
        Hint("Сведения о балансе и текущей высоте поступают от доверенного RPC. Проверка планов настраивается в разделе «Чек».")
        TextButton(onClick = { model.endpoint(endpoint) }, enabled = enabled && endpoint.isNotBlank()) {
            Text("Проверить и сохранить RPC")
        }
    }
}

@Composable
internal fun Plans(view: WalletView, identity: Identity, enabled: Boolean, model: WalletModel, exchange: () -> Unit) {
    var mode by rememberSaveable(view.selected) { mutableIntStateOf(0) }
    var id by rememberSaveable { mutableStateOf("") }
    var bind by remember { mutableStateOf(false) }
    Head("Планы")
    if (view.pin == null) Hint("Планы получены через доверенный RPC. В разделе «Чек» можно проверить квитанцию.", Amber)
    else Status("Планы · проверка подписей Simplex")
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf("Мои", "По ID", "Создать").forEachIndexed { index, text ->
            FilterChip(selected = mode == index, onClick = { mode = index }, label = { Text(text) })
        }
    }
    if (mode == 2) {
        NewPlan(identity, enabled && view.funds != null && view.pending == null, model)
        if (view.funds == null) Hint("Для открытия зарегистрируйте и пополните счёт, затем сверьтесь с L1.", Amber)
    } else if (mode == 1) {
        PanelBox {
            Text("Загрузить план", style = MaterialTheme.typography.titleMedium)
            Hint("Получите ID от спонсора. До отключения сети всем участникам нужно привязать ключи и обновить план.")
            Field("ID · 64 символа hex", id, { id = it }, 2)
            Action("Проверить и сохранить", enabled && id.isNotBlank()) { model.load(id) }
        }
    } else {
        val snap = view.snapshot
        if (view.ids.isNotEmpty()) {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                view.ids.forEachIndexed { i, key ->
                    FilterChip(selected = key == view.selected, onClick = { model.select(key) }, enabled = enabled,
                        label = { Text("${i + 1}  ·  ${key.take(8)}") })
                }
            }
        }
        if (snap == null) {
            PanelBox {
                Text("С кем вы будете обмениваться?", style = MaterialTheme.typography.titleMedium)
                Hint("Спонсор выбирает участников, направления и суммы. Залог покрывает допустимые одновременные требования. Один счёт может принять один платёж в плане.")
                Action("Создать план", enabled) { mode = 2 }
                TextButton(onClick = { mode = 1 }, enabled = enabled) { Text("У меня есть ID") }
            }
        } else {
            val me = snap.plan.index(identity.policy.account)
            PlanSummary(view, snap, me)
            if (snap.ready) Action(if (snap.locked == 0L) "Платёж и квитанция" else "Перейти к обмену", enabled, exchange)
            if (!snap.closed && snap.book.rows[me] == null) {
                Action("Привязать мой ключ · #$me", enabled && view.funds != null && view.pending == null) { bind = true }
            }
            if (!snap.ready && !snap.closed) Hint("После привязки всех участников нажмите «Сверить с L1» на каждом устройстве.")
            PanelBox { CopyValue("ID плана", view.selected) }
            Graph(snap, me)
            if (bind) Confirm(
                "Привязать позицию #$me?",
                "Комиссия ${identity.fee.crx()} CRX. Ключ и обязательства станут публичными. Сменить их до закрытия нельзя. За каждую поданную от вас и включённую в блок цепочку взимается ещё одна базовая комиссия.",
                "Подписать", { bind = false }
            ) { model.bind(view.selected) }
        }
    }
}

private fun Plan.describeRisk(q: Liability, paid: Int = 0): String {
    val remaining = q.recipients and paid.inv()
    if (remaining == 0) return "Все возможные выплаты из этого залога уже проведены."
    val amounts = bits(remaining).joinToString(" + ") { "#$it (${nodes[it].weight.crx()})" }
    return "Один из вариантов максимальной выплаты из остатка — $amounts = ${weight(remaining).crx()} CRX."
}

@Composable
private fun PlanSummary(view: WalletView, s: Snapshot, me: Int) {
    val plan = s.plan
    val confirmed = s.book.rows.count { it != null }
    val role = if (me == 0) "Спонсор" else "Позиция #$me · ${plan.nodes[me].weight.crx()} CRX"
    PanelBox {
        Status(when {
            s.closed -> "План закрыт"
            s.locked == 0L -> "Залог распределён"
            view.height >= plan.deadline - 1 -> "Срок подачи истёк · сверьте план"
            s.ready -> "Готов к обмену"
            else -> "Привязки  $confirmed / ${plan.n}"
        }, if (s.ready) Mint else Amber)
        Text(role, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
        Metric("Высота снимка", s.height.toString())
        Metric("Закрытие H", plan.deadline.toString(), Amber)
        Metric("Начальный залог", "${plan.reserve.crx()} CRX")
        Metric("Остаток залога", "${s.locked.crx()} CRX")
        Metric("Возвращено спонсору", "${s.refunded.crx()} CRX")
        Metric("Выплачено участникам", "${plan.weight(s.paid).crx()} CRX", Mint)
        if (plan.n > 2) s.liability?.let { Hint(plan.describeRisk(it, s.paid), Sky) }
        if (s.forks != 0) Hint("Обнаружена развилка у ${bits(s.forks).joinToString { "#$it" }}. Начисления учитывают общий залог.", Coral)
        if (s.paid and bit(me) != 0) Status("Моя выплата подтверждена")
        else if (s.terminal and bit(me) != 0) Hint("Путь включён. При отсутствии пересылки выплата произойдёт при закрытии.", Sky)
        else if (s.closed && view.received && s.edges[me] == 0) Hint("Путь не включён в срок. Выплата не состоялась.", Coral)
        view.lastSeen?.let { Hint("Снимок RPC · ${stamp(it)}") }
    }
}

@Composable
private fun Graph(s: Snapshot, me: Int) {
    PanelBox {
        Text("Участники и направления", style = MaterialTheme.typography.titleMedium)
        for ((i, v) in s.plan.nodes.withIndex()) {
            HorizontalDivider(color = Line)
            val state = when {
                s.paid and bit(i) != 0 -> "выплачено"
                s.edges[i] != 0 -> "передано"
                s.closed -> "закрыто"
                s.book.rows[i] == null -> "нет ключа"
                else -> "ключ подтверждён"
            }
            val label = "#$i" + (if (i == me) " · я" else "") + (if (i != 0) " · ${v.weight.crx()} CRX" else " · спонсор")
            Metric(label, state, if (s.book.rows[i] == null && !s.closed) Amber else Sky)
            Text(v.account.hex(), fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.sp, color = Muted)
            Hint(if (v.outgoing == 0) "Конечный получатель" else "Можно передать → ${bits(v.outgoing).joinToString { "#$it" }}")
        }
    }
}

@Composable
private fun NewPlan(identity: Identity, enabled: Boolean, model: WalletModel) {
    var advanced by rememberSaveable { mutableStateOf(false) }
    var target by rememberSaveable { mutableStateOf("") }
    var amount by rememberSaveable { mutableStateOf("1") }
    var blocks by rememberSaveable { mutableStateOf("7200") }
    var root by rememberSaveable { mutableStateOf("1") }
    var rows by rememberSaveable { mutableStateOf("") }
    var review by remember { mutableStateOf<Draft?>(null) }
    val result = remember(advanced, target, amount, blocks, root, rows) {
        runCatching {
            val acc = identity.policy.account
            if (advanced) Draft.graph(acc, root, rows, blocks) else Draft.direct(acc, target, amount, blocks)
        }
    }
    PanelBox {
        Text("Параметры плана", style = MaterialTheme.typography.titleMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Несколько участников", Modifier.weight(1f))
            Switch(checked = advanced, onCheckedChange = { advanced = it })
        }
        if (advanced) {
            Hint("Вы — #0. Введите назначения из #0 через запятую. У остальных по строке от #1 до #11 в порядке передачи.")
            Field("Назначения из #0", root, { root = it })
            Hint("Формат строки «счёт сумма назначения». Пример для #1 — 64 знака hex, пробел, 2.5, пробел, 2,3. В последнем поле у конечного получателя укажите дефис.")
            Field("Счета, CRX и назначения", rows, { rows = it }, 5)
        } else {
            Field("Счёт получателя · hex", target, { target = it }, 2)
            Field("Номинал · CRX", amount, { amount = it })
        }
        Field("Срок в блоках", blocks, { blocks = it })
        val draft = result.getOrNull()
        if (draft != null) {
            Metric("Залог", "${draft.reserve.crx()} CRX", Mint)
            if (advanced) {
                Hint(draft.plan.describeRisk(draft.plan.initial), Sky)
                val direct = draft.plan.weight(draft.vertices[0].outgoing)
                if (draft.reserve > direct) {
                    Hint("Разветвление после первого шага увеличивает залог на ${(draft.reserve - direct).crx()} CRX.", Amber)
                }
            }
            Metric("Комиссия открытия", "${((1 + draft.vertices.size) * identity.fee).crx()} CRX")
        } else if ((if (advanced) rows else target).isNotBlank()) {
            Hint(result.exceptionOrNull()?.display() ?: "Проверьте параметры", Amber)
        }
        Hint("Начисление возможно только при включении до H. Срок отсчитывается в блоках. На одного спонсора доступен один открытый план.")
        Action("Проверить перед открытием", enabled && draft != null) { review = draft }
    }
    review?.let { d ->
        val fee = (1 + d.vertices.size) * identity.fee
        val details = d.vertices.mapIndexed { i, v ->
            val to = bits(v.outgoing).joinToString { "#$it" }.ifBlank { "конец" }
            "#$i · ${v.weight.crx()} CRX → $to\n${v.account.hex()}"
        }.joinToString("\n\n")
        val risk = if (d.plan.n > 2) d.plan.describeRisk(d.plan.initial) + "\n\n" else ""
        Confirm("Заблокировать ${d.reserve.crx()} CRX?",
            "Комиссия ${fee.crx()} CRX. Срок ${d.lifetime} блоков. Риск спонсора достигает всего залога. Участники и суммы публичны.\n\n$risk$details",
            "Подписать", { review = null }) { model.open(d) }
    }
}

@Composable
internal fun ExchangePage(
    view: WalletView, identity: Identity, status: RadioStatus, enabled: Boolean, plans: () -> Unit,
    stop: () -> Unit, exchange: (String, Int?) -> Unit
) {
    val s = view.snapshot
    Head("Обмен по Bluetooth")
    if (s == null) {
        PanelBox {
            Text("Нужен подготовленный план")
            Hint("Привяжите ключ, дождитесь остальных и сохраните актуальный снимок перед отключением сети.")
            Action("Открыть планы", enabled, plans)
        }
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
    val valid = s.ready && knownHeight < s.plan.deadline - 1
    val isPaid = s.paid and bit(me) != 0
    val included = s.terminal and bit(me) != 0
    val stage = when {
        isPaid -> "Выплата подтверждена в L1"
        s.closed -> "План закрыт"
        view.receipt -> "Получена подписанная квитанция"
        view.sentTo != null -> "Исходящий платёж без ACK"
        included -> "Путь подтверждён в L1"
        view.received -> "Входящий путь на устройстве"
        !valid -> "Проверьте готовность плана"
        else -> "Можно работать без сети"
    }
    Hero("${view.selected.shortId()}   /   #$me", if (me == 0) "Спонсор" else "${node.weight.crx()} CRX", stage)
    PanelBox {
        Status(if (status.running) "BLE активен" else "Сеанс не запущен", if (status.running) Mint else Muted)
        Text(status.text, fontSize = 15.sp)
        if (status.running) Action("Остановить сеанс", true, stop)
        Metric("Известная высота", "$knownHeight")
        Metric("Включить до блока", "${s.plan.deadline}", Amber)
        when {
            isPaid -> Hint("Ваши ${node.weight.crx()} CRX начислены. Повтор квитанции не создаёт второй платёж.", Mint)
            s.closed -> Hint("Приём и подача путей завершены.")
            s.locked == 0L -> Hint("Средства распределены. Проверьте результат в разделе «Планы».")
            else -> Hint("В офлайне текущая высота неизвестна. ACK подтверждает запись на устройстве. Для выплаты путь должен попасть в блок до срока.", Amber)
        }
    }
    if (!valid) {
        Action("Проверить план", enabled, plans)
        return
    }
    if (me != 0) {
        PanelBox {
            Text(if (view.received) "Квитанция на ${node.weight.crx()} CRX" else "Получить ${node.weight.crx()} CRX",
                style = MaterialTheme.typography.titleMedium)
            if (view.received) Hint("Повтор доступен только для того же платежа. Второй раз товар не выдавайте.", Amber)
            else Hint("Одна входящая позиция. Не закрывайте приложение до получения пути.")
            Action(if (view.received) "Повторить квитанцию" else "Включить приём",
                enabled && (view.received || !s.occupied(me))) { exchange(view.selected, null) }
        }
    }
    if (targets.isNotEmpty()) {
        PanelBox {
            Text(if (me == 0) "Заплатить" else "Передать дальше", style = MaterialTheme.typography.titleMedium)
            for (to in targets) {
                val v = s.plan.nodes[to]
                val allowed = if (view.sentTo == null) !s.occupied(to) else view.sentTo == to
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected == to, onClick = { selected = to }, enabled = enabled && allowed)
                    Column {
                        Text("#$to  ·  ${v.weight.crx()} CRX")
                        Hint(v.account.hex().shortId(), if (allowed) Sky else Muted)
                    }
                }
            }
            if (me != 0 && !view.received) Hint("Перед пересылкой примите входящий платёж.")
            if (view.sentTo != null && !view.receipt) Hint("Исход уже неопределён. Можно повторить только тому же получателю.", Amber)
            if (!view.receipt && selected in targets) {
                val dest = s.plan.nodes[selected]
                Action(if (view.sentTo == null) "Отправить ${dest.weight.crx()} CRX" else "Повторить прежний пакет",
                    enabled && (me == 0 || view.received) && (view.sentTo != null || !s.occupied(selected))) { ask = true }
                if (ask) Confirm(
                    "Отправить ${dest.weight.crx()} CRX?",
                    "Получатель #$selected\n${dest.account.hex()}\n\nПосле записи пакета изменить назначение нельзя даже при обрыве." +
                        (if (me != 0) " При пересылке ваша собственная выплата по этому плану прекращается." else "") +
                        " За включённую подачу от вашего счёта спишется ${identity.fee.crx()} CRX.",
                    "Начать поиск", { ask = false }
                ) { exchange(view.selected, selected) }
            }
        }
    }
    if (s.locked > 0) Hint("При подключении к сети кошелёк попытается подать путь. За включение каждой собственной подачи взимается ${identity.fee.crx()} CRX. При коротком сроке используйте «Сверить с L1» вручную.")
}
