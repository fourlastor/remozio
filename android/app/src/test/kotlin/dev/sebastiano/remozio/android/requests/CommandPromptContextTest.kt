package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.CborValue
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import org.junit.Test

class CommandPromptContextTest {
    private val digest = CborValue.Bytes(ByteArray(32) { 0x11 })
    private fun bytes(value: String) = CborValue.Bytes(value.encodeToByteArray())
    private fun commandText(path: String, vararg arguments: String) = ApprovalCommandText(bytes(path), arguments.map(::bytes))

    @Test fun thePromptCanShowAShortPlainCommand() {
        val command = commandText("/usr/bin/id", "id", "-u")
        val prompt = CommandPromptContext.create(digest, "Studio", command)
        assertEquals(listOf("/usr/bin/id", "-u"), command.lines)
        assertEquals(1, command.argumentCount)
        assertNull(command.alternateName)
        assertEquals("/usr/bin/id -u", prompt.command)
        assertEquals("Studio", prompt.host)
        assertEquals("111111111111", prompt.reference)
    }

    @Test fun aMatchingFullPathDoesNotAddAnArgument() {
        val command = commandText("/usr/bin/id", "/usr/bin/id", "-u")
        assertEquals(listOf("/usr/bin/id", "-u"), command.lines)
        assertEquals(1, command.argumentCount)
        assertNull(command.alternateName)
        assertEquals("/usr/bin/id -u", CommandPromptContext.create(digest, "Studio", command).command)
    }

    @Test fun anAlternateNameIsVisibleAndUsesTheFallbackPrompt() {
        val command = commandText("/usr/bin/id", "other-name", "-u")
        assertEquals(listOf("/usr/bin/id", "-u"), command.lines)
        assertEquals(2, command.argumentCount)
        assertEquals("\"other-name\"", command.alternateName)
        assertNull(CommandPromptContext.create(digest, "Studio", command).command)
        assertEquals("\"\"", commandText("/usr/bin/id", "").alternateName)
    }

    @Test fun longOrUnusualCommandsUseTheFallback() {
        val lines = listOf("a".repeat(37), "é", "line\nfeed", "\\x80")
        lines.forEach { line -> assertNull(CommandPromptContext.create(digest, "Studio", commandText(line)).command) }
        assertEquals("a".repeat(36), CommandPromptContext.create(digest, "Studio", commandText("a".repeat(36))).command)
    }

    @Test fun theReferenceDependsOnTheRequestAndTheHostNameIsEscaped() {
        val next = CommandPromptContext.create(CborValue.Bytes(ByteArray(32) { 0x22 }), "Studio\n", commandText("id"))
        assertNotEquals("111111111111", next.reference)
        assertEquals("Studio\\n", next.host)
    }
}
