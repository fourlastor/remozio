package dev.sebastiano.remozio.android.requests

import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.graphics.toPixelMap
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.ui.RemozioTheme
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test

/** Two commands that differ only by a space can break into the same lines. The mark before the rest of the word tells them apart. */
class CommandBreakTest {
    @get:Rule val rule = createAndroidComposeRule<InboxEmptyPreviewActivity>()

    @Test fun aCutPathNeverLooksLikeTwoPaths() =
        differ("rm -rf /Users/me/Documents/old-backups", "rm -rf /Users/me/Documents /old-backups")

    @Test fun aCutNameNeverLooksLikeTwoNames() =
        differ("rm -rf ~/work/client-project.git-old-copy", "rm -rf ~/work/client-project .git-old-copy")

    @Test fun theSameCommandGivesTheSamePicture() = assertArrayEquals(picture("rm -rf /a b", 330), picture("rm -rf /a b", 330))

    private fun differ(whole: String, split: String) {
        for (width in 200..400 step 20) assertFalse("The commands look the same at $width dp", picture(whole, width).contentEquals(picture(split, width)))
    }

    private fun picture(script: String, width: Int): IntArray {
        val command = ApprovalCommandText(bytes("/bin/sh"), listOf(bytes("sh"), bytes("-c"), bytes(script)))
        rule.runOnUiThread { rule.activity.setContent { RemozioTheme(darkTheme = false) {
            Box(Modifier.width(width.dp).testTag("command")) { ApprovalCommand(command, Modifier) }
        } } }
        rule.waitForIdle()
        return rule.onNodeWithTag("command").captureToImage().toPixelMap().buffer
    }

    private fun bytes(text: String) = CborValue.Bytes(text.encodeToByteArray())
}
