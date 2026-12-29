package dev.sebastiano.remozio.android.transport

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/** The networks of the phone now. [local]: a Mac can be on one of them. */
internal class PhoneNetworks(val ids: Set<Long>, val local: Boolean) {
    val online get() = ids.isNotEmpty()
}

/** The phone's own hotspot is not in the answer, because Android does not report it as a network. */
internal fun phoneNetworks(context: Context): PhoneNetworks = try {
    val manager = checkNotNull(context.applicationContext.getSystemService(ConnectivityManager::class.java))
    // A connection starts at any time, also in the background, so no listener is there to ask.
    @Suppress("DEPRECATION") val all = manager.allNetworks.mapNotNull { network -> manager.getNetworkCapabilities(network)?.let { network.networkHandle to it } }
    val (mobile, local) = all.partition { (_, has) ->
        has.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) || has.hasTransport(NetworkCapabilities.TRANSPORT_SATELLITE) ||
            has.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }
    // Mobile networks for calls or messages only have no internet.
    val used = local + mobile.filter { (_, has) -> has.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) }
    PhoneNetworks(used.map { it.first }.toSet(), local.isNotEmpty())
} catch (_: RuntimeException) {
    // Unknown, so the phone looks on the local network first, as it does with Wi-Fi.
    PhoneNetworks(setOf(-1), true)
}
