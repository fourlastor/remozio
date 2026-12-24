package dev.sebastiano.remozio.android.requests

import android.os.SystemClock
import dev.remozio.phone.requests.ElapsedInstant

/** Sessions and this epoch live only in this process. Elapsed realtime includes deep sleep. */
internal object RequestElapsedClock {
    fun now() = ElapsedInstant(0, SystemClock.elapsedRealtime().toULong())
}
