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

internal class CheckedFile(val bytes: ByteArray, val witness: Witness,
    val sample: Boolean = false, val tamperRejected: Boolean = false)

internal data class Screen(
    val installation: Installation? = null,
    val view: WalletView? = null,
    val busy: String? = "Opening storage",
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
                fault("Opening", e)
            }
        }
        viewModelScope.launch {
            Installation.changes.collect {
                val wallet = current.value.installation?.wallet ?: return@collect
                try { reload(wallet) } catch (e: Exception) { Inspector.error("Local sync", e) }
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
                catch (secondary: Exception) { Inspector.error("Reading journal", secondary) }
            }
        }
    }

    private fun wallet() = requireNotNull(current.value.installation).wallet

    fun create(address: String, local: Boolean) = run("Creating keys") {
        val installation = Installation.create(app, address.trim(), local)
        current.update { it.copy(installation = installation) }
        "Local account created. Send the registration file to your sponsor."
    }

    fun endpoint(address: String) = run("Checking RPC") {
        wallet().endpoint(address)
        "Network and fee match"
    }

    fun sync() = run("Syncing") {
        if (wallet().sync()) {
            SyncWorker.enqueue(app)
            "Submission accepted. Waiting for block inclusion."
        } else "Ledger sync complete"
    }

    fun select(id: String) = run("Opening plan") { wallet().select(id); "" }

    fun load(id: String) = run("Checking plan") {
        val snap = wallet().importPlan(id.trim())
        "Plan checked at block ${snap.height}"
    }

    fun open(draft: Draft) = run("Signing and opening plan") {
        val id = wallet().open(draft.vertices, draft.lifetime)
        if (wallet().view().selected == id) "Plan open. Share the ID with the other participants."
        else "Waiting for a block for ${id.take(12)}…"
    }

    fun bind(id: String) = run("Signing key binding") {
        wallet().bind(id)
        if (wallet().view().pending == null) "Key binding included" else "Waiting for key confirmation"
    }

    fun exchange(id: String, target: Int?) { radio.start(wallet(), id, target) }
    fun denied() { current.update { it.copy(error = true, notice = "Allow nearby devices first") } }

    fun export(uri: Uri, log: Boolean) = run("Saving file") {
        val content = if (log) Inspector.export() else wallet().identity.registration.hex() + "\n"
        requireNotNull(app.contentResolver.openOutputStream(uri, "wt")).use {
            it.write(content.toByteArray(Charsets.UTF_8))
        }
        if (log) "Log exported" else "Public registration file saved"
    }

    fun setCommittee(pin: String) = run("Saving fingerprint") {
        wallet().pinCommittee(pin)
        clearProof()
        "Validator proof required for each plan"
    }

    fun clearProof() { current.update { it.copy(proof = null) } }

    fun showSample(closed: Boolean) = run("Verifying signatures and state") {
        clearProof()
        val file = if (closed) "receipt.cfw" else "ready.cfw"
        val raw = app.assets.open(file).use(Witness::read)
        val w = timed(Inspector::log, "CFW1", "Sample · ${raw.size} B") { ProofDemo.verify(raw) }
        check(w.snapshot.closed == closed)
        current.update { it.copy(proof = CheckedFile(raw, w, sample = true)) }
        Inspector.log("CFW1", "Sample block ${w.snapshot.height} · ${w.signers} hybrid signatures verified")
        ""
    }

    fun tamperSample() = run("Testing a changed copy") {
        val result = requireNotNull(current.value.proof)
        require(result.sample)
        timed(Inspector::log, "CFW1", "Rejected modified Merkle path") { ProofDemo.detectTamper(result.bytes) }
        current.update { it.copy(proof = CheckedFile(result.bytes, result.witness, sample = true, tamperRejected = true)) }
        ""
    }

    private fun acceptFile(raw: ByteArray, w: Witness): String {
        val s = w.snapshot
        current.update { it.copy(proof = CheckedFile(raw, w)) }
        Inspector.log("CFW1", "Block ${s.height} · ${w.signers}/${w.size} signatures · ${raw.size} B")
        return if (s.closed) "Closed plan verified" else "Open plan snapshot verified"
    }

    fun checkFile(uri: Uri, pin: String) = run("Checking file offline") {
        clearProof()
        val raw = requireNotNull(app.contentResolver.openInputStream(uri)).use(Witness::read)
        val w = timed(Inspector::log, "CFW1", "Offline verification") { Witness.verify(raw, pin) }
        acceptFile(raw, w)
    }

    fun fetchProof(id: String, pin: String) = run("Fetching and verifying block") {
        clearProof()
        val (raw, w) = wallet().fetchProof(id, pin)
        acceptFile(raw, w)
    }

    fun saveProof(uri: Uri) = run("Exporting receipt") {
        val file = requireNotNull(current.value.proof) { "Verify a receipt first" }
        requireNotNull(app.contentResolver.openOutputStream(uri, "wt")).use { it.write(file.bytes) }
        "Receipt saved · ${file.bytes.size} B"
    }

    fun dismiss() { current.update { it.copy(notice = "", error = false) } }
    override fun onCleared() { radio.close() }
}

internal class Draft(val vertices: List<Vertex>, val lifetime: Long) {
    val plan = Plan(0, 0, 0, vertices)
    val reserve = plan.reserve

    init { require(lifetime in 9L..604800L) { "Duration must be 9 to 604,800 blocks" } }

    companion object {
        private fun mask(value: String): Int {
            if (value == "-") return 0
            return value.split(",").fold(0) { m, item ->
                val i = item.trim().toInt()
                require(i in 1..11 && m and bit(i) == 0) { "Choose distinct numbers from 1 to 11" }
                m or bit(i)
            }
        }

        fun direct(account: ByteArray, target: String, amount: String, lifetime: String) = Draft(
            listOf(Vertex(account, 0, 2), Vertex(target.unhex(32), amount.amount(), 0)), lifetime.toLong()
        )

        fun graph(account: ByteArray, outgoing: String, lines: String, lifetime: String): Draft {
            val rows = lines.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
            require(rows.size in 1..11) { "Add 1 to 11 participants besides the sponsor" }
            val others = rows.map {
                val fields = it.split(Regex("\\s+"))
                require(fields.size == 3) { "Each line needs an account, amount and destinations" }
                Vertex(fields[0].unhex(32), fields[1].amount(), mask(fields[2]))
            }
            return Draft(listOf(Vertex(account, 0, mask(outgoing))) + others, lifetime.toLong())
        }
    }
}
