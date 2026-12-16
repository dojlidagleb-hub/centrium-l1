package org.centrium.frontier

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class CheckedFile(val bytes: ByteArray, val witness: Witness)

internal data class Screen(
    val installation: Installation? = null,
    val view: WalletView? = null,
    val busy: String? = "Открываем хранилище",
    val notice: String = "",
    val proof: CheckedFile? = null,
    val error: Boolean = false
)

internal class WalletModel(private val app: Application) : AndroidViewModel(app) {
    val radio = Radio(app)
    private val current = MutableStateFlow(Screen())
    val state = current.asStateFlow()

    init {
        viewModelScope.launch {
            try {
                val install = withContext(Dispatchers.IO) { Installation.open(app) }
                val view = withContext(Dispatchers.IO) { install?.wallet?.view() }
                current.value = Screen(install, view, null)
                if (view != null && (view.ids.isNotEmpty() || view.pending != null)) SyncWorker.enqueue(app)
            } catch (e: Exception) {
                fault("Открытие", e)
            }
        }
        viewModelScope.launch {
            Installation.changes.collect {
                val wallet = current.value.installation?.wallet ?: return@collect
                try { reload(wallet) } catch (e: Exception) { Inspector.error("Локальная сверка", e) }
            }
        }
    }

    private fun fault(label: String, e: Exception) {
        if (e is CancellationException) throw e
        Inspector.error(label, e)
        current.update { it.copy(busy = null, notice = e.display(), error = true) }
    }

    private suspend fun reload(wallet: Wallet) {
        val view = withContext(Dispatchers.IO) { wallet.view() }
        current.update { it.copy(view = view) }
    }

    private fun run(label: String, task: () -> String) {
        if (current.value.busy != null) return
        current.update { it.copy(busy = label, notice = "", error = false) }
        viewModelScope.launch {
            try {
                val note = withContext(Dispatchers.IO) { task() }
                current.value.installation?.wallet?.let { reload(it) }
                current.update { it.copy(busy = null, notice = note) }
            } catch (e: Exception) {
                fault(label, e)
                try { current.value.installation?.wallet?.let { reload(it) } }
                catch (secondary: Exception) { Inspector.error("Чтение журнала", secondary) }
            }
        }
    }

    private fun wallet() = requireNotNull(current.value.installation).wallet

    fun create(address: String, local: Boolean) = run("Создаём ключи") {
        val installation = Installation.create(app, address.trim(), local)
        current.update { it.copy(installation = installation) }
        "Аккаунт создан локально. Передайте файл регистрации спонсору."
    }

    fun endpoint(address: String) = run("Проверяем RPC") {
        wallet().endpoint(address)
        "Сеть и комиссия совпадают"
    }

    fun sync() = run("Сверяемся с сетью") {
        if (wallet().sync()) {
            SyncWorker.enqueue(app)
            "Подача принята. Дожидаемся включения в блок."
        } else "Сверка с реестром завершена"
    }

    fun select(id: String) = run("Открываем план") { wallet().select(id); "" }

    fun load(id: String) = run("Проверяем план") {
        val snap = wallet().importPlan(id.trim())
        "План проверен на высоте ${snap.height}"
    }

    fun open(draft: Draft) = run("Подписываем и открываем план") {
        val id = wallet().open(draft.vertices, draft.lifetime)
        if (wallet().view().selected == id) "План открыт. Передайте его ID участникам."
        else "Ждём блок для плана ${id.take(12)}…"
    }

    fun bind(id: String) = run("Подписываем строку") {
        wallet().bind(id)
        if (wallet().view().pending == null) "Привязка записана в реестр" else "Ожидаем подтверждения привязки"
    }

    fun exchange(id: String, target: Int?) { radio.start(wallet(), id, target) }
    fun denied() { current.update { it.copy(error = true, notice = "Нужны разрешения для устройств поблизости") } }

    fun export(uri: Uri, log: Boolean) = run("Сохраняем файл") {
        val content = if (log) Inspector.export() else wallet().identity.registration.hex() + "\n"
        requireNotNull(app.contentResolver.openOutputStream(uri, "wt")).use {
            it.write(content.toByteArray(Charsets.UTF_8))
        }
        if (log) "Журнал экспортирован" else "Сохранён публичный файл регистрации"
    }

    fun setCommittee(pin: String) = run("Сохраняем отпечаток") {
        wallet().pinCommittee(pin)
        clearProof()
        "Для каждого полученного плана требуется доказательство валидаторов"
    }

    fun clearProof() { current.update { it.copy(proof = null) } }

    private fun acceptFile(raw: ByteArray, w: Witness): String {
        val s = w.snapshot
        current.update { it.copy(proof = CheckedFile(raw, w)) }
        Inspector.log("CFW1", "Блок ${s.height} · ${w.signers}/${w.size} подписей · ${raw.size} Б")
        return if (s.closed) "Проверен итог закрытого плана" else "Проверен снимок открытого плана"
    }

    fun checkFile(uri: Uri, pin: String) = run("Проверяем файл без сети") {
        clearProof()
        val raw = requireNotNull(app.contentResolver.openInputStream(uri)).use(Witness::read)
        val w = timed(Inspector::log, "CFW1", "Автономная проверка") { Witness.verify(raw, pin) }
        acceptFile(raw, w)
    }

    fun fetchProof(id: String, pin: String) = run("Получаем и проверяем блок") {
        clearProof()
        val (raw, w) = wallet().fetchProof(id, pin)
        acceptFile(raw, w)
    }

    fun saveProof(uri: Uri) = run("Экспортируем квитанцию") {
        val file = requireNotNull(current.value.proof) { "Сначала проверьте квитанцию" }
        requireNotNull(app.contentResolver.openOutputStream(uri, "wt")).use { it.write(file.bytes) }
        "Сохранена квитанция · ${file.bytes.size} Б"
    }

    fun dismiss() { current.update { it.copy(notice = "", error = false) } }
    override fun onCleared() { radio.close() }
}

internal class Draft(val vertices: List<Vertex>, val lifetime: Long) {
    val plan = Plan(0, 0, 0, vertices)
    val reserve = plan.reserve

    init { require(lifetime in 9L..604800L) { "Срок от 9 до 604800 блоков" } }

    companion object {
        private fun mask(value: String): Int {
            if (value == "-") return 0
            return value.split(",").fold(0) { m, item ->
                val i = item.trim().toInt()
                require(i in 1..11 && m and bit(i) == 0) { "Укажите разные номера от 1 до 11" }
                m or bit(i)
            }
        }

        fun direct(account: ByteArray, target: String, amount: String, lifetime: String) = Draft(
            listOf(Vertex(account, 0, 2), Vertex(target.unhex(32), amount.amount(), 0)), lifetime.toLong()
        )

        fun graph(account: ByteArray, outgoing: String, lines: String, lifetime: String): Draft {
            val rows = lines.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
            require(rows.size in 1..11) { "От 1 до 11 участников, помимо спонсора" }
            val others = rows.map {
                val fields = it.split(Regex("\\s+"))
                require(fields.size == 3) { "В каждой строке нужны счёт, сумма и назначения" }
                Vertex(fields[0].unhex(32), fields[1].amount(), mask(fields[2]))
            }
            return Draft(listOf(Vertex(account, 0, mask(outgoing))) + others, lifetime.toLong())
        }
    }
}
