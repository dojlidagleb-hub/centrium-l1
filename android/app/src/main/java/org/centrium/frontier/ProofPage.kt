package org.centrium.frontier

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

@Composable
internal fun ProofPage(model: WalletModel, screen: Screen, enabled: Boolean) {
    val view = screen.view
    val fixed = view?.pin
    val result = screen.proof
    var value by rememberSaveable(fixed) { mutableStateOf(fixed ?: result?.witness?.fingerprint.orEmpty()) }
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

    Head("Проверка чека")
    if (result != null && result.witness.fingerprint == pin) {
        val w = result.witness
        val s = w.snapshot
        val p = s.plan
        PanelBox {
            Status("Подписи и состояние проверены")
            Text("${p.weight(s.paid).crx()} CRX", style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Bold, color = Mint)
            Hint("Выплачено всем получателям к блоку ${s.height}")
            Metric("Сеть", p.chain.toString())
            Metric("Голоса Simplex", "${w.signers} из ${w.size}")
            Metric("Состояние", if (s.closed) "План закрыт" else "План открыт", if (s.closed) Mint else Amber)
            Metric("Возвращено", "${s.refunded.crx()} CRX")
            Metric("Остаток залога", "${s.locked.crx()} CRX")
            val date = DateTimeFormatter.ofPattern("dd.MM.uuuu HH:mm:ss").withZone(ZoneId.systemDefault())
            Hint("Время блока · ${date.format(Instant.ofEpochMilli(w.timestamp))}")
            Hint("Чек подтверждает снимок. Он не доказывает свежесть блока или новую оплату. Сверьте ID плана, адрес и сумму.", Amber)
            Action("Сохранить .cfw · ${result.bytes.size} Б", enabled) {
                save.launch("centrium-${p.id.hex().take(12)}-${s.height}.cfw")
            }
            OutlinedButton(onClick = model::clearProof, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
                Text("Закрыть результат")
            }
        }
        PanelBox {
            Text("Кому начислено", style = MaterialTheme.typography.titleMedium)
            if (s.paid == 0) Hint("В этом блоке выплат по плану ещё нет.")
            for (i in bits(s.paid)) {
                CopyValue("#$i  ·  ${p.nodes[i].weight.crx()} CRX", p.nodes[i].account.hex())
            }
            CopyValue("ID плана", p.id.hex())
            CopyValue("Блок ${s.height}", w.block)
            CopyValue("Комитет", w.fingerprint)
        }
        return
    }
    PanelBox {
        Status("Без сети и аккаунта", Sky)
        Text("Проверить файл", style = MaterialTheme.typography.titleLarge)
        Hint("Получите отпечаток из доверенной копии genesis.json или у оператора своей сети по независимому каналу.")
        if (fixed != null && !canPin) {
            CopyValue("Закреплённый комитет", fixed)
        } else {
            Field("Отпечаток SHA-256", value, { if (it.length <= 80) value = it }, 3)
            Hint(if (valid) "64 символа · формат верный" else "Вставьте 64 шестнадцатеричных символа", if (valid) Mint else Muted)
        }
        Action("Выбрать файл .cfw", enabled && valid) {
            model.clearProof()
            open.launch(arrayOf("*/*"))
        }
        Hint("Чек содержит открытые данные плана, подписи валидаторов и путь Merkle. Проверка файла не меняет кошелёк.")
    }
    if (view != null) PanelBox {
        Text("Мои планы", style = MaterialTheme.typography.titleMedium)
        if (view.selected.isNotEmpty()) {
            CopyValue("Выбранный план", view.selected)
            Action("Получить чек из сети", enabled && valid && (fixed == null || fixed == pin)) {
                model.fetchProof(view.selected, pin)
            }
        }
        if (canPin) {
            Hint("Задайте комитет до первого плана. Затем приложение будет проверять каждый полученный план. Баланс и высоту сети по-прежнему сообщает RPC.")
            Action("Закрепить для кошелька", enabled && valid && pin != fixed) { confirm = true }
        } else if (fixed == null) {
            Hint("В кошельке уже есть планы без закреплённого комитета. Каждый чек можно проверить отдельно.", Amber)
        } else {
            Status("Для планов нужны подписи")
        }
    }
    if (confirm) Confirm("Закрепить комитет?",
        "Сверьте весь отпечаток. После появления первого плана изменить его в этом кошельке нельзя.\n\n$pin",
        "Закрепить", { confirm = false }) { model.setCommittee(pin) }
}
