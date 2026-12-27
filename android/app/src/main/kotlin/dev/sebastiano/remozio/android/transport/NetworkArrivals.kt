package dev.sebastiano.remozio.android.transport

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.conflate

/**
 * Emits when a network becomes available, and once for each network that already is.
 * It does not ask for internet access, because the Mac can be on a local network without it.
 */
internal fun networkArrivals(context: Context): Flow<Unit> = callbackFlow {
    val manager = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { trySend(Unit) }
    }
    val request = NetworkRequest.Builder().removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
    // Without the listener, the ordinary retries continue.
    val registered = try { manager.registerNetworkCallback(request, callback); true } catch (_: RuntimeException) { false }
    awaitClose { if (registered) manager.unregisterNetworkCallback(callback) }
}.conflate()
