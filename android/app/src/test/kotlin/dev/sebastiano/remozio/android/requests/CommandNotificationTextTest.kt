package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.*
import java.io.File
import kotlin.test.*
import org.junit.Test

class CommandNotificationTextTest {
    private fun bytes(value: String) = CborValue.Bytes(value.encodeToByteArray())
    private fun text(path: CborValue.Bytes, arguments: List<CborValue.Bytes>, folder: String = "/Users/alex/projects/app",
                     user: String? = "root", uid: UInt = 0u, mac: String = "Studio") =
        CommandNotificationText.create(path, arguments, bytes(folder), CommandTarget(uid, 20u, emptyList(), user), mac)
    private fun text(path: String, vararg arguments: String) = text(bytes(path), arguments.map(::bytes))
    private fun whole(value: String) = CommandNotificationText.Command.Whole(value)
    private fun short(path: String?, arguments: Int) = CommandNotificationText.Command.Shortened(path, arguments)

    @Test fun aCaptureSuppliesEveryFieldExceptTheMacName() {
        val capture = CommandCapture(File(checkNotNull(System.getProperty("remozio.test.commandCapture"))).readBytes(),
            CborLimits(32768, 32, 4096))
        assertEquals(CommandNotificationText.create(capture.executable.path, capture.arguments, capture.directory.path, capture.target, "Studio"),
            CommandNotificationText.create(capture, "Studio"))
    }

    @Test fun aShortCommandShowsEveryArgumentTheUserTheMacAndTheFolder() {
        val value = text("/usr/bin/id", "id", "-u")
        assertEquals(CommandNotificationText(0u, "root", "Studio", whole("/usr/bin/id -u"), "/Users/alex/projects/app"), value)
        assertEquals(whole("/usr/bin/id"), text("/usr/bin/id", "/usr/bin/id").command)
        assertEquals(whole("""/bin/echo "two words" "" "a;b" -n"""), text("/bin/echo", "echo", "two words", "", "a;b", "-n").command)
        assertEquals(whole("""/bin/echo "caffè""""), text("/bin/echo", "echo", "caffè").command)
    }

    @Test fun theLimitIsOneHundredTwentyCharactersForTheWholeCommand() {
        val fits = "a".repeat(120 - "/bin/echo ".length)
        assertEquals(whole("/bin/echo $fits"), text("/bin/echo", "echo", fits).command)
        assertEquals(short("/bin/echo", 1), text("/bin/echo", "echo", fits + "a").command)
        assertEquals(short("/bin/echo", 2000), text("/bin/echo", "echo", *Array(2000) { "x" }).command)
    }

    @Test fun anyEscapedCharacterGivesTheShortFormWithTheArgumentCount() {
        for (hidden in listOf("a\nb", "a\u202eb", "a\u200bb", "a\"b", "a\\b", "a\u00a0b")) {
            assertEquals(short("/bin/echo", 2), text("/bin/echo", "echo", "ok", hidden).command)
        }
        assertEquals(short("/bin/echo", 1), text(bytes("/bin/echo"), listOf(bytes("echo"), CborValue.Bytes(byteArrayOf(-1)))).command)
        assertEquals(short("\"/bin/e\\u{202e}cho\"", 0), text("/bin/e\u202echo", "e\u202echo").command)
    }

    @Test fun rightToLeftTextCannotMoveTheTextAroundIt() {
        assertEquals(short("/bin/echo", 1), text("/bin/echo", "echo", "שלום").command)
        assertEquals(short("\u2066\"/bin/שלום\"\u2069", 0), text("/bin/שלום", "שלום").command)
        assertEquals("\u2066שלום\u2069", text(bytes("/bin/id"), listOf(bytes("id")), mac = "שלום").mac)
    }

    @Test fun aDifferentArgumentZeroIsCountedAndNeverHidden() {
        assertEquals(short("/bin/busybox", 1), text("/bin/busybox", "rm").command)
        assertEquals(short("/bin/busybox", 3), text("/bin/busybox", "rm", "-r", "/tmp/x").command)
        assertEquals(short("/bin/id", 1), text("/bin/id", "").command)
    }

    @Test fun aPathThatAndroidWouldCutIsLeftOutAndTheArgumentsAreStillCounted() {
        val path = "/" + "d".repeat(400) + "/tool"
        assertEquals(short(null, 1), text(path, "tool", "x").command)
        assertNull(text(bytes("/bin/id"), listOf(bytes("id")), folder = path).folder)
        assertNotNull(text(bytes("/bin/id"), listOf(bytes("id")), folder = "/" + "d".repeat(399)).folder)
    }

    @Test fun aMissingNameLeavesTheUserNumberAndNamesCannotHideCharacters() {
        for (missing in listOf(null, "", " ")) {
            val value = text(bytes("/bin/id"), listOf(bytes("id")), user = missing, uid = 501u)
            assertNull(value.user); assertEquals(501u, value.uid)
        }
        val value = text(bytes("/bin/id"), listOf(bytes("id")), user = "ro\u202eot", mac = "Alex’s Mac")
        assertEquals("\"ro\\u{202e}ot\"", value.user); assertEquals("Alex’s Mac", value.mac)
    }
}
