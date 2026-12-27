package dev.sebastiano.remozio.android.requests

import dev.remozio.protocol.*
import kotlin.test.*

class ApprovalRequesterTest {
    @Test fun theNearestAppNamesTheRequest() {
        val requester = requester("/usr/bin/make", "/bin/zsh", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "/sbin/launchd")
        assertEquals("Terminal", requester.name)
        assertNull(requester.folder)
        assertEquals(listOf("launchd", "Terminal", "zsh", "make"), requester.chain)
    }

    @Test fun aHelperInsideAnAppHasTheNameOfThatApp() = assertEquals("Example Editor", requester("/bin/zsh",
        "/Applications/Example Editor.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper").name)

    @Test fun aCopyOfAnAppInAnotherFolderShowsThatFolder() {
        val copy = requester("/bin/zsh", "/Users/alex/Downloads/Terminal.app/Contents/MacOS/Terminal")
        assertEquals("Terminal", copy.name)
        assertEquals("/Users/alex/Downloads", copy.folder)
        for (path in listOf("/Applications2/Terminal.app/x", "/Applications/../tmp/Terminal.app/x", "/Terminal.app/x")) assertNotNull(requester(path).folder, path)
    }

    @Test fun withoutAnAppTheNearestProgramNamesTheRequest() {
        assertEquals("zsh", requester("/bin/zsh", "/usr/sbin/sshd").name)
        assertNull(requester().name)
        assertNull(requester(null).name)
    }

    @Test fun hiddenCharactersInANameStayVisible() =
        assertEquals("Term\\u{202e}inal", requester("/Applications/Term\u202einal.app/Contents/MacOS/x").name)

    private fun requester(vararg paths: String?) = approvalRequester(CapturedAncestry(AncestryCompleteness.COMPLETE,
        paths.map { CapturedAncestor(1u, 1u, it?.let { path -> CborValue.Bytes(path.encodeToByteArray()) }, 501u) },
        AncestryReason.NONE), developerUnknown = false)
}
