package dev.sebastiano.remozio.android.requests

import kotlin.test.*

class ApprovalLayoutTest {
    @Test fun theAnswersStayInPlaceOnPhonesInEachDirectionAndTextSize() {
        for (height in listOf(360f, 411f, 640f, 914f)) for (scale in listOf(1f, 1.5f, 2f))
            assertFalse(approvalAnswersScroll(height, scale), "$height dp at $scale")
    }

    @Test fun inAVeryLowWindowTheAnswersScrollSoTheCommandHasRoom() = assertTrue(approvalAnswersScroll(300f, 2f))

    @Test fun theMoreButtonLeavesItsRoomToTheCommandInALowWindowWithLargeText() {
        for ((height, scale) in listOf(360f to 1f, 360f to 1.5f, 640f to 2f, 914f to 2f)) assertTrue(approvalOffersMore(height, scale), "$height dp at $scale")
        for (height in listOf(300f, 360f, 411f)) assertFalse(approvalOffersMore(height, 2f), "$height dp")
    }

    @Test fun longNamesScrollSoonerWithLargeText() {
        val name = "a".repeat(70)
        assertFalse(approvalHeaderScrolls(1f, name))
        assertTrue(approvalHeaderScrolls(2f, name))
        assertFalse(approvalHeaderScrolls(2f, "Terminal", "root", "Studio Mac"))
    }

    /** The lines that a command of [columns] characters shows, without the marks. */
    private fun lines(text: String, columns: Int) = commandLines(text, columns).split('\u200B').map { it.replace("\u2060", "") }

    @Test fun aLineCannotEndAfterASlashInsideAPath() =
        assertEquals("rm -r /\u2060private/\u2060tmp", commandLines("rm -r /private/tmp", 30))

    @Test fun aLongWordBreaksBeforeASeparatorAndThenBeforeADot() {
        assertEquals(listOf("https://example.com", "/releases/latest", "?channel=stable"), lines("https://example.com/releases/latest?channel=stable", 20))
        assertEquals(listOf("downloads.example", ".organisation"), lines("downloads.example.organisation", 20))
        assertEquals(listOf("a".repeat(50)), lines("a".repeat(50), 20))
    }

    @Test fun aShortStartOfAPathNeverBreaksOff() = assertEquals(listOf("/a/" + "b".repeat(40)), lines("/a/" + "b".repeat(40), 20))

    @Test fun theMarksDoNotChangeTheCommand() {
        val command = "curl -o /tmp/x https://a.example.com/b/c?d=e&f=g\n--header=accept/json;q=1"
        for (columns in 1..60) assertEquals(command, commandLines(command, columns).replace("\u2060", "").replace("\u200B", ""))
    }

    @Test fun onlyASpaceOrANewArgumentEndsALineWithoutAMark() {
        assertTrue(endsInsideWord("/a/b", 2))
        assertTrue(endsInsideWord("a-b", 2))
        assertFalse(endsInsideWord("/a /b", 3))
        assertFalse(endsInsideWord("/a\n/b", 3))
        assertFalse(endsInsideWord("/a/b", 4))
    }

    @Test fun aWordJoinerFromTheMacIsVisible() {
        val shown = ApprovalCommandText(dev.remozio.protocol.CborValue.Bytes("/bin/a\u2060b".encodeToByteArray()), emptyList())
        assertTrue(shown.hasUnusualCharacters)
        assertFalse('\u2060' in shown.command)
        assertTrue(ApprovalCommandText(dev.remozio.protocol.CborValue.Bytes("/bin/a\u200Bb".encodeToByteArray()), emptyList()).hasUnusualCharacters)
    }

    @Test fun oneStepNeverSkipsWhatTheArrowCovered() {
        for (page in 96..600) {
            val step = approvalMoreStep(page.toFloat(), covered = 48f)
            assertTrue(approvalArrowFits(page.toFloat(), 48f))
            assertTrue(page - step >= 48f && step >= 48f, "page $page")
        }
        assertFalse(approvalArrowFits(95f, 48f))
        assertEquals(400f, approvalMoreStep(500f, covered = 0f), .01f)
    }
}
