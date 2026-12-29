package dev.sebastiano.remozio.android.relay

import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import dev.remozio.phone.relay.PhoneRelayGrant
import dev.remozio.protocol.*
import java.io.File
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test

/** The real Keystore and file system. An own folder and key keep the access of an installed app untouched. */
class AndroidRelayGrantFilesTest {
    private val alias = "remozio.relay-access.test"
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private val root = File(app.cacheDir, "relay-access-test")
    private val context = object : ContextWrapper(app) {
        override fun getApplicationContext(): Context = this
        override fun getNoBackupFilesDir() = root
    }
    private val folder = File(root, "relay-access")
    private val first = CborValue.Bytes(ByteArray(16) { 0x1a })
    private val second = CborValue.Bytes(ByteArray(16) { 0x2b })
    private val token = "synthetic-token"
    private val emulator = Build.HARDWARE == "ranchu"
    private fun open() = if (emulator) AndroidRelayGrantFiles(context, alias, setOf(KeyProperties.SECURITY_LEVEL_SOFTWARE))
        else AndroidRelayGrantFiles(context, alias)
    private fun ready(secret: Int) = PhoneRelayGrant.create(ByteArray(32) { secret.toByte() }).let {
        it.answered(it.secretHash, PhoneRelayRoute("https://relay.example.org", ByteArray(32) { 1 }, ByteArray(32) { 2 },
            listOf(PhoneRelayHeader("CF-Access-Client-Secret", token)), PhoneRelayState.READY)) { error("same address") }
    }
    private fun forgetKey() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)

    @Before fun prepare() { clean(); assertTrue(root.mkdirs()) }
    @After fun clean() { root.deleteRecursively(); forgetKey() }

    @Test fun keepsOneEncryptedFileForEachPairingAcrossARestart() {
        assertNull(open().read(first)); assertTrue(open().records().isEmpty())
        open().run { write(first, PhoneRelayGrant.create(ByteArray(32) { 9 })); write(first, ready(1)); write(second, ready(2)) }
        val files = open()
        assertEquals(setOf(first, second), files.records())
        val read = checkNotNull(files.read(first))
        assertTrue(read.ready); assertArrayEquals(ready(1).secretHash, read.secretHash); assertEquals(token, read.route?.headers?.single()?.value)
        assertArrayEquals(ready(2).secretHash, files.read(second)?.secretHash)
        for (file in checkNotNull(folder.listFiles())) assertFalse(token in file.readBytes().toString(Charsets.ISO_8859_1))
        files.delete(first); files.delete(first)
        assertEquals(setOf(second), open().records()); assertNull(open().read(first)); assertNotNull(open().read(second))
    }

    @Test fun aDamagedFileReadsAsNoneAndCanBeReplaced() {
        open().write(first, ready(1))
        val file = checkNotNull(folder.listFiles()).single()
        val good = file.readBytes()
        for (bad in listOf(byteArrayOf(), good.copyOf(40), ByteArray(50_000), good.copyOf().also { it[30] = (it[30] + 1).toByte() })) {
            file.writeBytes(bad)
            assertNull(open().read(first)); assertEquals(setOf(first), open().records())
        }
        open().write(first, ready(2))
        assertArrayEquals(ready(2).secretHash, open().read(first)?.secretHash)
    }

    @Test fun aFileOfAnotherPairingReadsAsNone() {
        open().write(first, ready(1))
        val file = checkNotNull(folder.listFiles()).single()
        file.copyTo(File(folder, file.name.replace("1a", "2b")))
        assertNull(open().read(second)); assertNotNull(open().read(first))
    }

    @Test fun aLostKeyCostsOnlyTheOldFiles() {
        open().write(first, ready(1)); forgetKey()
        assertNull(open().read(first))
        open().write(first, ready(2)); assertNotNull(open().read(first))
    }

    @Test fun theAppNeverUsesAKeyOutsideSecureHardware() {
        assumeTrue(emulator)
        assertThrows(IllegalStateException::class.java) { AndroidRelayGrantFiles(context, alias).write(first, ready(1)) }
        assertTrue(open().records().isEmpty())
    }
}
