package dev.sebastiano.remozio.android.relay

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.remozio.protocol.CborValue
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidRelayReadsTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val name = "relay-reads-test"
    private val first = CborValue.Bytes(ByteArray(16) { 0x51 })
    private val second = CborValue.Bytes(ByteArray(16) { 0x52 })
    private fun reads() = AndroidRelayReads(context, name)

    @After fun clean() { context.deleteSharedPreferences(name) }

    @Test fun theCountSurvivesARestartAndEndsWithTheDay() {
        assertEquals(0, reads().spent(first, 7))
        reads().add(first, 7, 120); reads().add(first, 7, 120); reads().add(second, 7, 120)
        assertEquals(240, reads().spent(first, 7)); assertEquals(120, reads().spent(second, 7)); assertEquals(0, reads().spent(first, 8))
        reads().add(second, 8, 120)
        // A count of another day goes away, also for a pairing that no longer exists.
        assertEquals(1, context.getSharedPreferences(name, Context.MODE_PRIVATE).all.size)
        assertEquals(120, reads().spent(second, 8))
    }

    @Test fun aDamagedCountReadsAsZero() {
        val key = "51".repeat(16)
        for (damage in listOf("", "7", "7:x", "7:1:2")) {
            context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().putString(key, damage).commit()
            assertEquals(0, reads().spent(first, 7))
        }
        context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().putInt(key, 7).commit()
        assertEquals(0, reads().spent(first, 7)); reads().add(first, 7, 120); assertEquals(120, reads().spent(first, 7))
    }
}
