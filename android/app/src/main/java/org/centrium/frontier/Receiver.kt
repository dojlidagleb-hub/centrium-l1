package org.centrium.frontier

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.os.ParcelUuid
import java.util.UUID

/** Permissions are checked by Radio.start. Revocation or adapter shutdown terminates the exchange. */
@SuppressLint("MissingPermission")
internal class Receiver(
    radio: Radio, adapter: BluetoothAdapter, wallet: Wallet, id: String, service: UUID,
    private val manager: BluetoothManager
) : Exchange(radio, adapter, wallet, id, service) {
    private var server: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private lateinit var request: ByteArray
    private var peer: BluetoothDevice? = null
    private var mtu = 23
    private var ack: ByteArray? = null
    private val reader = Reassembler()
    private var lastActivity = 0L
    private var accepted = false
    private var repeated = false

    override fun begin() {
        request = wallet.slots.request(id)
        val gatt = requireNotNull(manager.openGattServer(radio.app, callbacks)) { "GATT-сервер недоступен" }
        server = gatt
        val api = BluetoothGattService(service, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        for (uuid in listOf(invoiceId, ackId)) {
            check(api.addCharacteristic(BluetoothGattCharacteristic(uuid,
                BluetoothGattCharacteristic.PROPERTY_READ, BluetoothGattCharacteristic.PERMISSION_READ)))
        }
        check(api.addCharacteristic(BluetoothGattCharacteristic(paymentId,
            BluetoothGattCharacteristic.PROPERTY_WRITE, BluetoothGattCharacteristic.PERMISSION_WRITE)))
        check(gatt.addService(api)) { "Не удалось создать сервис GATT" }
        radio.show("Создаём сервис GATT")
        post(12_000) { if (advertiser == null) radio.finish("Тайм-аут запуска GATT") }
        post(120_000) { radio.finish(result("Время приёма истекло")) }
    }

    private fun result(otherwise: String) = when {
        repeated -> "Повтор квитанции · товар повторно не выдавайте"
        accepted -> "Путь записан · можно повторить ACK"
        else -> otherwise
    }

    private fun advertise() {
        val adv = requireNotNull(adapter.bluetoothLeAdvertiser) { "Телефон не поддерживает рекламу BLE" }
        val config = AdvertiseSettings.Builder().setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_LOW).setConnectable(true).build()
        val data = AdvertiseData.Builder().setIncludeDeviceName(false).setIncludeTxPowerLevel(false)
            .addServiceUuid(ParcelUuid(service)).build()
        advertiser = adv
        adv.startAdvertising(config, data, advertising)
    }

    private val advertising = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) = post {
            radio.show("Приём открыт на 2 минуты · ожидаем плательщика")
            Inspector.log("ADV", "UUIDv8 · CFI1 ${request.size} Б · +${elapsed()} мс")
        }

        override fun onStartFailure(errorCode: Int) = post {
            radio.finish("Реклама BLE не запущена · код $errorCode")
        }
    }

    private fun resetPeer() {
        lastActivity++
        peer = null
        ack = null
        reader.reset()
        mtu = 23
    }

    private fun touch() {
        val token = ++lastActivity
        post(20_000) {
            if (token == lastActivity) {
                val device = peer ?: return@post
                resetPeer()
                server?.cancelConnection(device)
                radio.show("Тайм-аут собеседника · ждём повтор")
            }
        }
    }

    private fun respond(device: BluetoothDevice, req: Int, status: Int, offset: Int = 0, bytes: ByteArray? = null) {
        if (server?.sendResponse(device, req, status, offset, bytes) != true) {
            Inspector.log("ATT", "Ответ потерян · статус $status")
            if (peer == device) resetPeer()
            server?.cancelConnection(device)
        }
    }

    private val callbacks = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService) = post {
            check(status == BluetoothGatt.GATT_SUCCESS && service.uuid == this@Receiver.service) {
                "Сервис GATT не опубликован · код $status"
            }
            advertise()
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) = post {
            if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
                if (peer != null && peer != device) {
                    server?.cancelConnection(device)
                    Inspector.log("BLE", "Второе подключение отклонено")
                } else {
                    peer = device
                    touch()
                    radio.show("Клиент подключён · ATT MTU $mtu")
                }
            } else if (peer == device) {
                resetPeer()
                Inspector.log("BLE", "Разрыв · статус $status · частичный буфер очищен")
                radio.show(result("Ожидаем переподключение"))
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) = post {
            if (peer == device && mtu in 23..517) {
                this@Receiver.mtu = mtu
                Inspector.log("MTU", "Сервер $mtu · данные ${Packets.capacity(mtu)} Б")
            }
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice, requestId: Int, offset: Int, characteristic: BluetoothGattCharacteristic
        ) = post {
            val value = when (characteristic.uuid) { invoiceId -> request; ackId -> ack; else -> null }
            if (device != peer || value == null) {
                respond(device, requestId, BluetoothGatt.GATT_READ_NOT_PERMITTED)
            } else if (offset !in 0..value.size) {
                respond(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET)
            } else {
                touch()
                val part = Packets.slice(value, mtu, offset)
                val label = if (characteristic.uuid == ackId) "CFA1" else "CFI1"
                Inspector.log("READ", "$label · смещение $offset · ${part.size}/${value.size} Б")
                respond(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, part)
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice, requestId: Int, characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray
        ) {
            val frame = value.copyOf()
            post {
                if (device != peer || characteristic.uuid != paymentId || offset != 0 || preparedWrite || !responseNeeded) {
                    if (responseNeeded) respond(device, requestId, BluetoothGatt.GATT_WRITE_NOT_PERMITTED)
                    return@post
                }
                touch()
                ack = null
                Inspector.log("RX", "Кадр ${frame.size} Б · ATT MTU $mtu · +${elapsed()} мс")
                try {
                    val packet = reader.push(mtu, frame)
                    if (packet != null) {
                        Inspector.log("CRC", "CFM1 · ${packet.size} Б · CRC32 совпадает")
                        // Never expose ACK or report the last write as successful before disk commit.
                        val receipt = wallet.slots.accept(id, packet)
                        ack = receipt.ack
                        repeated = receipt.duplicate
                        if (repeated) radio.show(result(""))
                        else radio.show("Путь сохранён · квитанция доступна · +${elapsed()} мс")
                        if (!accepted) changed(sync = true)
                        accepted = true
                    }
                } catch (e: Exception) {
                    reader.reset()
                    Inspector.error("Отказ при приёме", e)
                    respond(device, requestId, BluetoothGatt.GATT_FAILURE)
                    radio.show("Платёж отклонён · ${e.display()}")
                    return@post
                }
                respond(device, requestId, BluetoothGatt.GATT_SUCCESS)
            }
        }

        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) = post {
            respond(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED)
        }
    }

    override fun release() {
        val gatt = server
        server = null
        try {
            advertiser?.stopAdvertising(advertising)
        } finally {
            advertiser = null
            try { peer?.let { gatt?.cancelConnection(it) } } finally {
                resetPeer()
                gatt?.close()
            }
        }
    }
}
