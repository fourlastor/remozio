package dev.sebastiano.remozio.android.routing

import android.content.Context
import android.content.SharedPreferences
import dev.remozio.protocol.CborValue
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** The last model that each paired Mac sent. It only selects a picture, also while the Mac is out of reach. */
internal class MacModels(private val preferences: SharedPreferences) {
    constructor(context: Context) : this(context.applicationContext.getSharedPreferences("mac-models-v1", Context.MODE_PRIVATE))

    private val mutableState = MutableStateFlow(preferences.all.mapNotNull { (id, model) -> (model as? String)?.let { id to it } }.toMap())
    /** The keys are [key]s of enrollment records. */
    val state = mutableState.asStateFlow()

    fun save(recordID: CborValue.Bytes, model: String) {
        val id = key(recordID)
        if (state.value[id] == model) return
        mutableState.update { it + (id to model) }
        preferences.edit().putString(id, model).apply()
    }

    /** Forgets the Macs that are not paired any more. */
    fun retain(recordIDs: Collection<CborValue.Bytes>) {
        val gone = state.value.keys - recordIDs.map(::key).toSet()
        if (gone.isEmpty()) return
        mutableState.update { it - gone }
        preferences.edit().also { edit -> gone.forEach(edit::remove) }.apply()
    }

    companion object {
        fun key(recordID: CborValue.Bytes) = recordID.copyBytes().joinToString("") { "%02x".format(it) }
    }
}
