package org.centrium.frontier

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.os.Build
import android.os.ParcelUuid
import java.util.UUID

/** Exactly one ATT operation is outstanding. Each retry has a fresh scanner and GATT identity. */
@SuppressLint("MissingPermission")
internal class Sender(
    radio: Radio, adapter: BluetoothAdapter, wallet: Wallet, id: String, service: UUID,
    private val to: Int
) : Exchange(radio, adapter, wallet, id, service) {
    private enum class Phase { SCAN, CONNECT, MTU, DISCOVER, INVOICE, WRITE, ACK, BACKOFF }
    private var phase = Phase.SCAN
    private var generation = 0L
    private var attempt = 0
    private var scanner: BluetoothLeScanner? = null
    private var scan: ScanCallback? = null
    private var client: BluetoothGatt? = null
    private var mtu = 23
    private var frames: List<ByteArray> = emptyList()
    private var index = 0

    private fun stage(next: Phase, delay: Long = 12_000) {
        phase = next
        val token = ++generation
        post(delay) {
            if (token != generation) return@post
            if (next == Phase.MTU) {
                Inspector.log("MTU", "No response · using MTU 23")
                discover(requireNotNull(client))
            } else retry("Timed out at $next")
        }
    }

    override fun begin() {
        attempt++
        mtu = 23
        stage(Phase.SCAN, 16_000)
        val discover = requireNotNull(adapter.bluetoothLeScanner) { "BLE scanner unavailable" }
        scanner = discover
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) = post {
                if (scan !== this || phase != Phase.SCAN) return@post
                stopScan()
                val peer = result.device
                radio.show("Service found · RSSI ${result.rssi} dBm")
                stage(Phase.CONNECT)
                client = requireNotNull(peer.connectGatt(radio.app, false, callbacks, BluetoothDevice.TRANSPORT_LE)) {
                    "Could not create GATT client"
                }
            }

            override fun onScanFailed(errorCode: Int) = post {
                if (scan === this) retry("Scan failed · $errorCode")
            }
        }
        scan = callback
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(service)).build()
        val config = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        radio.show("Looking for #$to · attempt $attempt/3")
        discover.startScan(listOf(filter), config, callback)
    }

    private fun stopScan() {
        val old = scan
        scan = null
        if (old != null) scanner?.stopScan(old)
        scanner = null
    }

    override fun release() {
        generation++
        val gatt = client
        client = null
        frames = emptyList()
        index = 0
        try { stopScan() } finally {
            try { gatt?.disconnect() } finally { gatt?.close() }
        }
    }

    private fun retry(reason: String) {
        if (phase == Phase.BACKOFF) return
        phase = Phase.BACKOFF
        release()
        Inspector.log("RETRY", "$reason · attempt $attempt")
        if (attempt >= 3) {
            radio.finish("$reason. Check the log and retry with the same recipient")
        } else {
            radio.show("$reason · restarting at frame one")
            post(1200L * attempt) { begin() }
        }
    }

    private fun discover(gatt: BluetoothGatt) {
        stage(Phase.DISCOVER)
        if (!gatt.discoverServices()) retry("GATT discovery did not start")
    }

    private fun attribute(gatt: BluetoothGatt, uuid: UUID) =
        requireNotNull(gatt.getService(service)?.getCharacteristic(uuid)) { "Missing GATT characteristic" }

    private fun read(gatt: BluetoothGatt, uuid: UUID) {
        stage(if (uuid == invoiceId) Phase.INVOICE else Phase.ACK)
        val c = attribute(gatt, uuid)
        require(c.properties and BluetoothGattCharacteristic.PROPERTY_READ != 0)
        if (!gatt.readCharacteristic(c)) retry("GATT read did not start")
    }

    @Suppress("DEPRECATION")
    private fun write(gatt: BluetoothGatt) {
        val c = attribute(gatt, paymentId)
        require(c.properties and BluetoothGattCharacteristic.PROPERTY_WRITE != 0)
        val frame = frames[index]
        stage(Phase.WRITE)
        Inspector.log("TX", "Frame ${index + 1}/${frames.size} · ${frame.size} B · +${elapsed()} ms")
        val type = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        val ok = if (Build.VERSION.SDK_INT >= 33) {
            gatt.writeCharacteristic(c, frame, type) == BluetoothStatusCodes.SUCCESS
        } else {
            c.writeType = type
            c.value = frame
            gatt.writeCharacteristic(c)
        }
        if (!ok) retry("GATT write did not start")
    }

    private fun got(gatt: BluetoothGatt, uuid: UUID, status: Int, value: ByteArray) = post {
        if (client !== gatt) return@post
        if (status != BluetoothGatt.GATT_SUCCESS) {
            retry("Read rejected · $status")
            return@post
        }
        if (phase == Phase.INVOICE && uuid == invoiceId) {
            Inspector.log("READ", "CFI1 · ${value.size} B")
            val packet = wallet.slots.prepare(id, to, value)
            changed(sync = false)
            frames = Packets.frames(packet, mtu)
            index = 0
            radio.show("Sending ${packet.size} B · ${frames.size} frames")
            write(gatt)
        } else if (phase == Phase.ACK && uuid == ackId) {
            Inspector.log("READ", "CFA1 · ${value.size} B")
            wallet.slots.acknowledge(id, value)
            changed(sync = true)
            radio.finish("Receipt verified in ${elapsed()} ms · L1 sync required")
        }
    }

    private val callbacks = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) = post {
            if (client !== gatt) return@post
            if (status != BluetoothGatt.GATT_SUCCESS || newState == BluetoothProfile.STATE_DISCONNECTED) {
                retry("GATT disconnected · code $status")
            } else if (phase == Phase.CONNECT && newState == BluetoothProfile.STATE_CONNECTED) {
                if (radio.requestLargerMtu && attempt < 3) {
                    radio.show("GATT connected · requesting MTU 247")
                    stage(Phase.MTU, 3000)
                    if (!gatt.requestMtu(247)) discover(gatt)
                } else {
                    radio.show("GATT connected · using MTU 23 frames")
                    discover(gatt)
                }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) = post {
            if (client !== gatt || phase != Phase.MTU) return@post
            if (status == BluetoothGatt.GATT_SUCCESS && mtu in 23..517) this@Sender.mtu = mtu
            Inspector.log("MTU", "Client MTU ${this@Sender.mtu} · status $status")
            discover(gatt)
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) = post {
            if (client !== gatt || phase != Phase.DISCOVER) return@post
            if (status != BluetoothGatt.GATT_SUCCESS || gatt.getService(service) == null) {
                retry("Service unavailable · code $status")
                return@post
            }
            attribute(gatt, ackId)
            attribute(gatt, paymentId)
            radio.show("Reading signed invoice #$to")
            read(gatt, invoiceId)
        }

        @Deprecated("Android 12 callback")
        @Suppress("DEPRECATION")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int
        ) = got(gatt, characteristic.uuid, status, characteristic.value?.copyOf() ?: byteArrayOf())

        override fun onCharacteristicRead(
            gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray, status: Int
        ) = got(gatt, characteristic.uuid, status, value.copyOf())

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) = post {
            if (client !== gatt || phase != Phase.WRITE || characteristic.uuid != paymentId) return@post
            if (status != BluetoothGatt.GATT_SUCCESS) {
                retry("Write rejected · $status")
                return@post
            }
            Inspector.log("ATT", "Frame acknowledged ${index + 1}/${frames.size}")
            index++
            if (index == frames.size) {
                radio.show("Packet delivered · checking receipt")
                read(gatt, ackId)
            } else write(gatt)
        }

        override fun onServiceChanged(gatt: BluetoothGatt) = post {
            if (client === gatt) retry("GATT service changed")
        }
    }
}
