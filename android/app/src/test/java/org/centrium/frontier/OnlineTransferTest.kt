package org.centrium.frontier

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class OnlineTransferTest {
    @Test fun amountsAreExactAndRejectOverflow() {
        assertEquals(1L, "0.000000001".onlineAmount())
        assertEquals(1500000000001L, "1500,000000001".onlineAmount())
        for (raw in listOf("", "-1", "0", "0.0000000001", "1e2", "9999999999", "1,2.3")) {
            assertThrows(IllegalArgumentException::class.java) { raw.onlineAmount() }
        }
    }

    @Test fun onlineHistoryUsesTheSameHashAcrossOutboxAndInclusion() {
        val op = OnlineRecord("01".repeat(32), "ab".repeat(32), UNIT, 1000, 10, null)
        val disk = JSONObject().put("pending", JSONObject().put("online", op.json()))
        assertEquals(listOf(op), onlineRecords(JSONObject(disk.toString())))
        val included = op.copy(height = 7, status = "Included")
        recordOnline(disk, included)
        disk.remove("pending")
        recordOnline(disk, included)
        assertEquals(listOf(included), onlineRecords(JSONObject(disk.toString())))
    }
}
