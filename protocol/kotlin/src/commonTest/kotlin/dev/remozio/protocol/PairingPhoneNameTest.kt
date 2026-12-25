package dev.remozio.protocol

import kotlin.test.*

class PairingPhoneNameTest {
    @Test fun aReadableDeviceNameStaysUnchanged() {
        for (name in listOf("Pixel 11 Pro", "Ada’s phone", "電話", "📱", "👩\u200d💻", "❤\ufe0f")) assertEquals(name, PairingPhoneName.from(name))
    }
    @Test fun unreadableCharactersAreLeftOut() {
        assertEquals("Pixel 11", PairingPhoneName.from("  Pixel\n\u202e 11\u0000 "))
        assertEquals("ab", PairingPhoneName.from("a\ud83db"))
        for (name in listOf("", "   ", "\n\t", "\u200e", "\u061c", "\udcf1", "\u200b", "\u00a0\u2060", "\u3164")) assertNull(PairingPhoneName.from(name))
    }
    @Test fun aLongNameEndsAtAWholeCharacter() {
        assertEquals("a".repeat(64), PairingPhoneName.from("a".repeat(65)))
        assertEquals("é".repeat(32), PairingPhoneName.from("é".repeat(40)))
        assertEquals("a" + "📱".repeat(15), PairingPhoneName.from("a" + "📱".repeat(16)))
    }
}
