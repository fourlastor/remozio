package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.CborValue

/** Present only a short, plain command in the platform prompt. The request keeps its own binding. */
internal class CommandPromptContext private constructor(
    val reference: String,
    val host: String,
    val command: String?,
) {
    companion object {
        private const val LABEL_LIMIT = 36

        fun create(requestDigest: CborValue.Bytes, host: String, command: ApprovalCommandText): CommandPromptContext {
            val lines = command.lines
            val short = if (command.alternateName == null && lines.sumOf { it.length.toLong() } + (lines.size - 1) <= LABEL_LIMIT &&
                lines.all { line -> line.all { it in ' '..'~' && it != '\\' } }) lines.joinToString(" ") else null
            return CommandPromptContext(commandIdentityText(requestDigest).take(12),
                ByteText.quoted(host.encodeToByteArray()).removeSurrounding("\""), short)
        }
    }
}
