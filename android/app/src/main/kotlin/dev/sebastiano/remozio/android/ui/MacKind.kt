package dev.sebastiano.remozio.android.ui

/** The kinds of Mac that the app can draw. A MacBook Air and a MacBook Pro look the same at this size. */
internal enum class MacKind { LAPTOP, IMAC, MINI, STUDIO, PRO }

/** The kind behind a model identifier such as `Mac16,8`. Null for a virtual machine and for every model that this table does not know. */
internal fun macKind(model: String?): MacKind? = when {
    model == null -> null
    model.startsWith("MacBook") -> MacKind.LAPTOP
    model.startsWith("iMac") -> MacKind.IMAC
    model.startsWith("Macmini") -> MacKind.MINI
    model.startsWith("MacPro") -> MacKind.PRO
    model.startsWith("Mac") -> KINDS[model.removePrefix("Mac")]
    else -> null
}

/** Since 2022 the identifier no longer names the kind. These are the models in the CoreTypes list of macOS 27.3. */
private val KINDS = listOf(
    MacKind.LAPTOP to "14,2 14,5 14,6 14,7 14,9 14,10 14,15 15,3 15,6 15,7 15,8 15,9 15,10 15,11 15,12 15,13 " +
        "16,1 16,5 16,6 16,7 16,8 16,12 16,13 17,2 17,3 17,4 17,5 17,6 17,7 17,8 17,9 17,10 17,11 17,12 17,13 18,1",
    MacKind.IMAC to "15,4 15,5 16,2 16,3 18,2 18,3 18,4",
    MacKind.MINI to "14,3 14,12 16,10 16,11 17,16 18,5",
    MacKind.STUDIO to "13,1 13,2 14,13 14,14 15,14 16,9 17,14 17,15",
    MacKind.PRO to "14,8",
).flatMap { (kind, models) -> models.split(' ').map { it to kind } }.toMap()
