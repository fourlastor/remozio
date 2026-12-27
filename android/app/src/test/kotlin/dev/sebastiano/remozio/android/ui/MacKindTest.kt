package dev.sebastiano.remozio.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class MacKindTest {
    @Test fun olderIdentifiersNameTheirKind() {
        assertEquals(MacKind.LAPTOP, macKind("MacBookPro18,2"))
        assertEquals(MacKind.LAPTOP, macKind("MacBookAir10,1"))
        assertEquals(MacKind.IMAC, macKind("iMac21,1"))
        assertEquals(MacKind.MINI, macKind("Macmini9,1"))
        assertEquals(MacKind.PRO, macKind("MacPro7,1"))
    }

    @Test fun newerIdentifiersNeedTheTable() {
        assertEquals(MacKind.LAPTOP, macKind("Mac16,8"))
        assertEquals(MacKind.IMAC, macKind("Mac16,3"))
        assertEquals(MacKind.MINI, macKind("Mac16,10"))
        assertEquals(MacKind.STUDIO, macKind("Mac16,9"))
        assertEquals(MacKind.PRO, macKind("Mac14,8"))
    }

    @Test fun anUnknownModelHasNoKind() {
        for (model in listOf(null, "", "Mac", "Mac99,1", "VirtualMac2,1", "Linux")) assertNull(model, macKind(model))
    }
}
