package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.CapturedAncestry
import dev.remozio.protocol.CapturedSigningStatus
import dev.remozio.protocol.CommandCapture
import dev.remozio.protocol.CommandCapturePayload

/**
 * The program that a person would say started the command, from the parent processes that the Mac observed.
 * A program can copy any name, so this never says that the name is genuine. [folder] is set when an app is not where macOS and
 * installers put apps.
 */
internal class ApprovalRequester(val name: String?, val folder: String?, val developerUnknown: Boolean, val chain: List<String>)

private const val APP = ".app/"
private val APP_FOLDERS = listOf("/Applications", "/System/Applications", "/System/Library/CoreServices")

internal fun approvalRequester(capture: CommandCapturePayload) = approvalRequester(capture.ancestry,
    developerUnknown = capture is CommandCapture && capture.requester.signing.status != CapturedSigningStatus.VALIDATED)

internal fun approvalRequester(ancestry: CapturedAncestry, developerUnknown: Boolean): ApprovalRequester {
    // The nearest parent comes first. Escaped text keeps hidden characters visible.
    val paths = ancestry.entries.mapNotNull { it.executablePath?.copyBytes()?.let(ByteText::quoted)?.removeSurrounding("\"") }
        .filter { it.isNotEmpty() }
    val app = paths.firstOrNull { APP in it }
    val appPath = app?.substringBefore(APP)
    val folder = appPath?.substringBeforeLast('/', "")
    val known = folder == null || "/.." !in folder && APP_FOLDERS.any { folder == it || folder.startsWith("$it/") }
    return ApprovalRequester(
        name = (appPath?.substringAfterLast('/') ?: paths.firstOrNull()?.substringAfterLast('/'))?.takeIf { it.isNotBlank() },
        folder = folder.takeUnless { known },
        developerUnknown = developerUnknown,
        chain = paths.asReversed().map { path ->
            if (APP in path) path.substringBefore(APP).substringAfterLast('/') else path.substringAfterLast('/')
        },
    )
}
