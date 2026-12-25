package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.CborValue
import dev.remozio.protocol.CommandCapturePayload
import dev.remozio.protocol.CommandTarget
import java.text.Bidi

/** What a notification says about one authenticated request. A null path is too long to show in full. */
internal data class CommandNotificationText(
    val uid: UInt,
    val user: String?,
    val mac: String,
    val command: Command,
    val folder: String?,
) {
    sealed interface Command {
        /** The executable path and every argument. */
        data class Whole(val text: String) : Command
        /** The text left out [arguments] arguments, and the notification must say so. */
        data class Shortened(val executable: String?, val arguments: Int) : Command
    }

    /** Approve is offered only when this text names the whole command. */
    val showsWholeCommand get() = command is Command.Whole

    companion object {
        /** The limit for a whole command, from section 5.3 of the approval UX specification. */
        private const val WHOLE_COMMAND_LIMIT = 120
        /** Android cuts long notification text without a notice. A longer path is replaced by a sentence. */
        private const val PATH_LIMIT = 400

        /** [mac] is the name saved at pairing. All other text comes from the signed request. */
        fun create(capture: CommandCapturePayload, mac: String): CommandNotificationText =
            create(capture.executable.path, capture.arguments, capture.directory.path, capture.target, mac)

        internal fun create(executable: CborValue.Bytes, arguments: List<CborValue.Bytes>, folder: CborValue.Bytes,
                            target: CommandTarget, mac: String) = CommandNotificationText(
            target.uid, target.observedName?.takeIf { it.isNotBlank() }?.let(::name), name(mac),
            command(executable, arguments), path(folder))

        private fun command(executable: CborValue.Bytes, arguments: List<CborValue.Bytes>): Command {
            val display = CommandDisplayArguments(executable, arguments)
            val values = listOf(executable) + display.parameters
            // One byte gives at least a quarter of a character. This avoids formatting a very large command.
            if (display.alternateName == null && values.sumOf { it.copyBytes().size.toLong() } <= WHOLE_COMMAND_LIMIT * 4L) {
                val shown = values.map { commandArgumentText(it.copyBytes()) }
                val text = shown.joinToString(" ")
                if (text.length <= WHOLE_COMMAND_LIMIT && shown.none(::isUnusual)) return Command.Whole(text)
            }
            return Command.Shortened(path(executable), display.count)
        }

        private fun path(value: CborValue.Bytes): String? {
            val bytes = value.copyBytes()
            if (bytes.size > PATH_LIMIT * 4) return null
            return commandArgumentText(bytes).takeIf { it.length <= PATH_LIMIT }?.let(::isolated)
        }

        /** A name keeps its spaces and accents. Quotes appear only when it contains an escape. */
        private fun name(value: String): String {
            val quoted = ByteText.quoted(value.encodeToByteArray())
            return isolated(if ('\\' in quoted) quoted else value)
        }

        /** Right-to-left text can move the words around it, so the short form does not show it. */
        private fun isUnusual(shown: String) = '\\' in shown || isRightToLeft(shown)
        private fun isRightToLeft(text: String) = Bidi.requiresBidi(text.toCharArray(), 0, text.length)
        private fun isolated(text: String) = if (isRightToLeft(text)) "\u2066$text\u2069" else text
    }
}

/** A program can act on a name that differs from its executable path or file name. */
internal class CommandDisplayArguments(executable: CborValue.Bytes, arguments: List<CborValue.Bytes>) {
    val alternateName = arguments.firstOrNull()?.takeUnless { isNameOf(it.copyBytes(), executable.copyBytes()) }
    val parameters = arguments.drop(1)
    val count = parameters.size + if (alternateName == null) 0 else 1

    private fun isNameOf(name: ByteArray, path: ByteArray) = name.contentEquals(path) ||
        name.contentEquals(path.copyOfRange(path.lastIndexOf('/'.code.toByte()) + 1, path.size))
}

/** One argument as section 6.3 of the approval UX specification shows it. A plain argument needs no quotes. */
internal fun commandArgumentText(bytes: ByteArray): String =
    if (bytes.isNotEmpty() && bytes.all { it.toInt().toChar() in PLAIN_CHARACTERS }) bytes.decodeToString() else ByteText.quoted(bytes)

private val PLAIN_CHARACTERS = (('A'..'Z') + ('a'..'z') + ('0'..'9') + "_./:=@%+,-".toList()).toSet()
