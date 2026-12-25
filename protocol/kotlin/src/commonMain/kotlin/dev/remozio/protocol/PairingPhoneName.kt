package dev.remozio.protocol

/** The name that a phone gives itself during pairing. It only helps the user recognize the phone, and grants nothing. */
object PairingPhoneName {
    const val MAXIMUM_BYTES = 64

    fun isValid(name: String): Boolean = isDisplayableText(name, MAXIMUM_BYTES)

    /** Makes a valid name from a device name, or returns null when nothing readable is left. */
    fun from(deviceName: String): String? {
        val name = StringBuilder()
        var size = 0
        var index = 0
        while (index < deviceName.length) {
            val pair = deviceName[index].isHighSurrogate() && index + 1 < deviceName.length && deviceName[index + 1].isLowSurrogate()
            val character = deviceName.substring(index, index + if (pair) 2 else 1)
            index += character.length
            if (!pair && character[0].isSurrogate() || !codePoints(character).all(::isDisplayable)) continue
            size += character.encodeToByteArray().size
            if (size > MAXIMUM_BYTES) break
            name.append(character)
        }
        return name.toString().trim().takeIf(::isValid)
    }
}

/** Characters that show nothing alone. Some emoji and scripts need them between other characters. */
private val invisible = listOf(
    0x20..0x20, 0xa0..0xa0, 0xad..0xad, 0x34f..0x34f, 0x115f..0x1160, 0x1680..0x1680, 0x17b4..0x17b5,
    0x180b..0x180f, 0x2000..0x200d, 0x202f..0x202f, 0x205f..0x2064, 0x206a..0x206f, 0x2800..0x2800, 0x3000..0x3000,
    0x3164..0x3164, 0xfe00..0xfe0f, 0xfeff..0xfeff, 0xffa0..0xffa0, 0xe0000..0xe0fff,
)

/** Rejects text without a visible character, invalid UTF-16, control characters, line separators and characters that change the text direction. */
internal fun isDisplayableText(text: String, maximumBytes: Int): Boolean {
    val size = try { text.encodeToByteArray(throwOnInvalidSequence = true).size } catch (_: CharacterCodingException) { return false }
    return size in 1..maximumBytes && codePoints(text).all(::isDisplayable) &&
        codePoints(text).any { n -> invisible.none { n in it } }
}

private fun isDisplayable(n: Int) =
    n >= 32 && n !in 127..159 && n !in 0x2028..0x202e && n !in 0x2066..0x2069 && n != 0x061c && n != 0x200e && n != 0x200f
