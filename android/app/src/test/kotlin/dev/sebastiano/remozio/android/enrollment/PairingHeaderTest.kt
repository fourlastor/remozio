package dev.sebastiano.remozio.android.enrollment

import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.MacScreen
import org.junit.Assert.assertEquals
import org.junit.Test

class PairingHeaderTest {
    @Test fun `the Mac shows the app sign only when it is paired`() {
        val paired = setOf(PairingPhase.COMPLETE, PairingPhase.ALREADY_PAIRED)
        for (phase in PairingPhase.entries) assertEquals(phase.name, phase in paired, pairingScreen(phase) == MacScreen.ON)
    }

    @Test fun `a pairing that the Mac may have saved is not called failed`() {
        assertEquals(R.string.pairing_setup_failed_title, pairingTitle(PairingScreenState(PairingPhase.FAILED)))
        assertEquals(R.string.macs_setup_incomplete, pairingTitle(PairingScreenState(PairingPhase.FAILED, mayHaveSavedSetup = true)))
    }
}
