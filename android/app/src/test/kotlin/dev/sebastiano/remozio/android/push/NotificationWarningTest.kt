package dev.sebastiano.remozio.android.push

import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NotificationWarningTest {
    @Test fun warningAppearsOnlyWhenRequestsCannotNotify() {
        assertEquals(NotificationWarning.PERMISSION, notificationWarning(NotificationAccess.PERMISSION_REQUIRED))
        assertEquals(NotificationWarning.APP_SETTINGS, notificationWarning(NotificationAccess.APP_DISABLED))
        assertEquals(NotificationWarning.CHANNEL_SETTINGS, notificationWarning(NotificationAccess.CHANNEL_DISABLED))
        for (access in listOf(NotificationAccess.ALLOWED, NotificationAccess.QUIET, NotificationAccess.CHANNEL_MISSING,
                              NotificationAccess.UNAVAILABLE, null)) {
            assertEquals(NotificationWarning.NONE, notificationWarning(access), "$access")
        }
    }

    @Test fun settingsOpenOnlyWhenAndroidWillNotShowTheDialog() {
        assertTrue(notificationPermissionNeedsSettings(granted = false, showsRationale = false))
        assertFalse(notificationPermissionNeedsSettings(granted = false, showsRationale = true))
        assertFalse(notificationPermissionNeedsSettings(granted = true, showsRationale = false))
    }
}
