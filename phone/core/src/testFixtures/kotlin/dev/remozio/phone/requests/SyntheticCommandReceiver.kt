package dev.remozio.phone.requests

import dev.remozio.protocol.ChannelScope

/** Runs the real receiver over memory. [nextFrame] returns the frames of the Mac, and null at the end. */
fun syntheticCommandReceiver(
    enrollment: CommandRequestEnrollment, phoneID: ByteArray, enrollmentEpoch: ByteArray, clock: () -> ElapsedInstant,
    nextFrame: suspend () -> ByteArray?, onSend: suspend (ByteArray) -> Unit, onClose: () -> Unit,
): CommandRequestReceiver = CommandRequestReceiver.bind(enrollment, object : RequestMessageChannel {
    override val scope = ChannelScope(enrollment.macID.copyBytes(), enrollment.accountID.copyBytes(), phoneID, enrollmentEpoch)
    override val commandSchemas = setOf(1uL)
    override val maximumPayloadBytes = 65_536
    override suspend fun receive() = nextFrame()
    override suspend fun send(bytes: ByteArray) = onSend(bytes)
    override fun close() = onClose()
}, phoneID, enrollmentEpoch, queryRetainedOnStart = true, clock = clock)
