package dev.sebastiano.remozio.android.routing

import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import dev.remozio.protocol.CborValue
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test

class MacModelsTest {
    // Its own file, so the test never changes the models of paired Macs.
    private val preferences = InstrumentationRegistry.getInstrumentation().targetContext.getSharedPreferences("mac-models-test", Context.MODE_PRIVATE)
    private fun id(value: Int) = CborValue.Bytes(ByteArray(16) { value.toByte() })

    @After fun clean() { preferences.edit().clear().commit() }

    @Test fun theLastModelStaysUntilTheMacIsNotPairedAnyMore() {
        val models = MacModels(preferences)
        models.save(id(1), "Mac16,8")
        models.save(id(2), "Mac16,9")
        models.save(id(1), "Mac16,10")
        assertEquals(mapOf(MacModels.key(id(1)) to "Mac16,10", MacModels.key(id(2)) to "Mac16,9"), MacModels(preferences).state.value)

        models.retain(listOf(id(2)))
        assertEquals(mapOf(MacModels.key(id(2)) to "Mac16,9"), models.state.value)
        assertEquals(models.state.value, MacModels(preferences).state.value)
    }
}
