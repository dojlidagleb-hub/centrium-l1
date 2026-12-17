package org.centrium.frontier

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

internal val invoiceId: UUID = UUID.fromString("27bdf101-30d3-4f4a-aa84-36ac2cb23b21")
internal val paymentId: UUID = UUID.fromString("27bdf102-30d3-4f4a-aa84-36ac2cb23b21")
internal val ackId: UUID = UUID.fromString("27bdf103-30d3-4f4a-aa84-36ac2cb23b21")

internal data class RadioStatus(val running: Boolean = false, val text: String = "Bluetooth idle")

/** One serialized actor per foreground wallet. No disk, crypto or RPC on the UI thread. */
internal class Radio(val app: Context, val requestLargerMtu: Boolean = true) {
    companion object {
        val permissions = arrayOf(
            Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE
        )
        fun granted(context: Context) = permissions.all {
            context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
    }

    private val thread = HandlerThread("Centrium ATT").apply { start() }
    val handler = Handler(thread.looper)
    private val state = MutableStateFlow(RadioStatus())
    val status = state.asStateFlow()
    private var current: Exchange? = null

    @SuppressLint("MissingPermission")
    fun start(wallet: Wallet, id: String, target: Int?) {
        handler.post {
            if (current != null) return@post
            try {
                check(granted(app)) { "Allow nearby devices" }
                val manager = requireNotNull(app.getSystemService(BluetoothManager::class.java))
                val adapter = requireNotNull(manager.adapter) { "No Bluetooth adapter" }
                check(adapter.isEnabled) { "Turn on Bluetooth" }
                val view = wallet.view()
                val snap = requireNotNull(view.snapshot) { "Load a plan" }
                require(view.selected == id && snap.ready) {
                    "Plan inactive or missing participant keys"
                }
                require(canInclude(view.height, snap.plan.deadline)) {
                    "Too late to submit · inclusion requires a block before ${snap.plan.deadline}"
                }
                val me = snap.plan.index(wallet.identity.policy.account)
                val to = target ?: me
                val service = Packets.service(snap.plan.id, to)
                val exchange = if (target == null) {
                    Receiver(this, adapter, wallet, id, service, manager)
                } else {
                    require(to in bits(snap.plan.nodes[me].outgoing)) { "Unknown link" }
                    require(me == 0 || view.received) { "Receive a payment first" }
                    require(view.sentTo == null || view.sentTo == to) { "You already chose another recipient" }
                    Sender(this, adapter, wallet, id, service, to)
                }
                current = exchange
                show("Preparing BLE · #$to")
                exchange.begin()
            } catch (e: Exception) {
                Inspector.error("Starting BLE", e)
                finish(e.display())
            }
        }
    }

    fun active(e: Exchange) = current === e
    fun show(message: String) {
        Inspector.log("BLE", message)
        state.value = RadioStatus(true, message)
    }

    fun finish(message: String) {
        val previous = current
        current = null
        if (previous != null) {
            handler.removeCallbacksAndMessages(previous)
            try { previous.release() } catch (e: Exception) { Inspector.error("Closing BLE", e) }
        }
        Inspector.log("BLE", message)
        state.value = RadioStatus(false, message)
        Installation.changes.update { it + 1 }
    }

    fun stop() { handler.post { if (current != null) finish("Session stopped. Journal saved") } }
    fun close() {
        handler.post {
            if (current != null) finish("BLE closed")
            thread.quitSafely()
        }
    }
}

internal abstract class Exchange(
    protected val radio: Radio, protected val adapter: BluetoothAdapter, protected val wallet: Wallet,
    protected val id: String, protected val service: UUID
) {
    private val started = SystemClock.elapsedRealtime()
    abstract fun begin()
    abstract fun release()

    protected fun elapsed() = SystemClock.elapsedRealtime() - started

    protected fun post(delay: Long = 0, block: () -> Unit) {
        radio.handler.postAtTime({
            if (radio.active(this)) {
                try { block() } catch (e: Exception) {
                    Inspector.error("GATT", e)
                    radio.finish(e.display())
                }
            }
        }, this, SystemClock.uptimeMillis() + delay)
    }

    protected fun changed(sync: Boolean) {
        Installation.changes.update { it + 1 }
        if (sync) try { SyncWorker.enqueue(radio.app) } catch (e: Exception) {
            Inspector.error("WorkManager queue", e)
        }
    }
}
