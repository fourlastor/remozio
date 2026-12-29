package dev.sebastiano.remozio.android.transport

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Needs Wi-Fi and mobile data, which every emulator has, so it runs only there. It turns them off and on again. */
@RunWith(AndroidJUnit4::class)
class PhoneNetworksTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private fun shell(command: String) = instrumentation.uiAutomation.executeShellCommand(command).use { android.os.ParcelFileDescriptor.AutoCloseInputStream(it).readBytes() }
    private fun networks() = phoneNetworks(instrumentation.targetContext)
    private fun waitFor(online: Boolean, local: Boolean): PhoneNetworks {
        val end = System.nanoTime() + 20_000_000_000
        while (true) {
            val now = networks()
            if (now.online == online && now.local == local) return now
            assertTrue("online=${now.online} local=${now.local}", System.nanoTime() < end)
            Thread.sleep(100)
        }
    }

    @After fun restore() { shell("svc wifi enable"); shell("svc data enable") }

    @Test fun onlyWiFiCanHaveAMacAndEachChangeIsAnotherSetOfNetworks() {
        assumeTrue(android.os.Build.HARDWARE == "ranchu")
        shell("svc data enable"); shell("svc wifi enable")
        // The emulator does not always join its own network by itself.
        shell("cmd wifi connect-network AndroidWifi open")
        val wifi = waitFor(online = true, local = true)
        assertEquals(wifi.ids, networks().ids)
        shell("svc wifi disable")
        assertNotEquals(wifi.ids, waitFor(online = true, local = false).ids)
        shell("svc data disable"); waitFor(online = false, local = false)
    }
}
