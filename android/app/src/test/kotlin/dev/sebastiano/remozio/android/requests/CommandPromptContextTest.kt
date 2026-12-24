package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.CborValue
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import org.junit.Test

class CommandPromptContextTest {
    private val digest = CborValue.Bytes(ByteArray(32) { 0x11 })

    @Test fun thePromptCanShowAShortPlainCommand() {
        val prompt = CommandPromptContext.create(digest, "Studio", listOf("/usr/bin/id", "-u"))
        assertEquals("/usr/bin/id -u", prompt.command)
        assertEquals("Studio", prompt.host)
        assertEquals("111111111111", prompt.reference)
    }

    @Test fun longOrUnusualCommandsUseTheFallback() {
        val lines = listOf("a".repeat(37), "é", "line\nfeed", "\\x80")
        lines.forEach { line -> assertNull(CommandPromptContext.create(digest, "Studio", listOf(line)).command) }
        assertEquals("a".repeat(36), CommandPromptContext.create(digest, "Studio", listOf("a".repeat(36))).command)
    }

    @Test fun theReferenceDependsOnTheRequestAndTheHostNameIsEscaped() {
        val next = CommandPromptContext.create(CborValue.Bytes(ByteArray(32) { 0x22 }), "Studio\n", listOf("id"))
        assertNotEquals("111111111111", next.reference)
        assertEquals("Studio\\n", next.host)
    }
}
