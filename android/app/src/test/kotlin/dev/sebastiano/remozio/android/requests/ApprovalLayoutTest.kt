package dev.sebastiano.remozio.android.requests

import kotlin.test.*

class ApprovalLayoutTest {
    @Test fun theAnswersStayInPlaceOnPhonesInEachDirectionAndTextSize() {
        for (height in listOf(360f, 411f, 640f, 914f)) for (scale in listOf(1f, 1.5f, 2f))
            assertFalse(approvalAnswersScroll(height, scale), "$height dp at $scale")
    }

    @Test fun inAVeryLowWindowTheAnswersScrollSoTheCommandHasRoom() = assertTrue(approvalAnswersScroll(300f, 2f))

    @Test fun aLineCannotEndAfterASlashInsideAPath() {
        assertEquals("rm -r /\u2060private/\u2060tmp", keepPathsWhole("rm -r /private/tmp"))
        assertEquals("rm -r /private/tmp", keepPathsWhole("rm -r /private/tmp").replace("\u2060", ""))
    }

    @Test fun aWordJoinerFromTheMacIsVisible() {
        val shown = ApprovalCommandText(dev.remozio.protocol.CborValue.Bytes("/bin/a\u2060b".encodeToByteArray()), emptyList())
        assertTrue(shown.hasUnusualCharacters)
        assertFalse('\u2060' in shown.command)
    }
}
