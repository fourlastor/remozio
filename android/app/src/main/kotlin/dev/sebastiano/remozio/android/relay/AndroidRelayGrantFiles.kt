package dev.sebastiano.remozio.android.relay

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import dev.sebastiano.remozio.android.push.hex
import dev.sebastiano.remozio.android.push.registrationIdentifier
import dev.remozio.phone.relay.PhoneRelayGrant
import dev.remozio.phone.relay.PhoneRelayGrantCipher
import dev.remozio.protocol.CborValue
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * One encrypted file for each pairing, without backup. It is apart from the pairings, so a damaged file never costs a pairing.
 * The key also works while the phone is locked, because a push must be able to open a connection.
 */
internal class AndroidRelayGrantFiles(
    context: Context, private val keyAlias: String = "remozio.relay-access.v1",
    /** Only a test on an emulator, which has no secure hardware, accepts other keys. */
    private val securityLevels: Set<Int> = setOf(KeyProperties.SECURITY_LEVEL_STRONGBOX, KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT),
) : RelayGrantFiles {
    private val parent = context.applicationContext.also { check(!it.isDeviceProtectedStorage) }.noBackupFilesDir
    private val directory = File(parent, "relay-access")
    private var cipher: PhoneRelayGrantCipher? = null

    override fun records(): Set<CborValue.Bytes> =
        directory.list().orEmpty().mapNotNull { registrationIdentifier(it.substringBefore('.'), 16) }.toSet()

    override fun read(recordID: CborValue.Bytes): PhoneRelayGrant? {
        val input = try { file(recordID).openRead() } catch (failure: FileNotFoundException) {
            // A first save that stopped halfway leaves only a ".new" file. Its hash never went out, so it costs nothing.
            if (listOf("", ".bak").none { File(directory, recordID.hex() + it).exists() }) return null
            throw failure
        }
        val bytes = input.use { it.readNBytes(PhoneRelayGrantCipher.MAXIMUM_BYTES + 1) }
        return cipher().open(recordID, bytes)
    }

    override fun write(recordID: CborValue.Bytes, grant: PhoneRelayGrant) {
        if (!directory.isDirectory) { check(directory.mkdirs()); sync(parent) }
        val bytes = cipher().seal(recordID, grant)
        val file = file(recordID)
        val output = file.startWrite()
        try { output.write(bytes); output.fd.sync(); file.finishWrite(output) }
        catch (failure: Exception) { file.failWrite(output); throw failure }
        sync(directory)
    }

    override fun delete(recordID: CborValue.Bytes) {
        file(recordID).delete()
        if (directory.isDirectory) sync(directory)
        check(recordID !in records())
    }

    private fun file(recordID: CborValue.Bytes) = AtomicFile(File(directory, recordID.hex()))

    private fun cipher(): PhoneRelayGrantCipher = cipher ?: PhoneRelayGrantCipher(key()).also { cipher = it }

    /** Without the old key, an old file counts as damaged, and the phone asks the Mac again. */
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!store.containsAlias(keyAlias)) {
            try { generate(strongBox = true) }
            catch (_: StrongBoxUnavailableException) { generate(strongBox = false) }
        }
        val key = checkNotNull(store.getKey(keyAlias, null) as? SecretKey)
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
        check(key.encoded == null && info.origin == KeyProperties.ORIGIN_GENERATED && info.keySize == 256)
        check(info.securityLevel in securityLevels)
        check(!info.isUserAuthenticationRequired && !info.isUnlockedDeviceRequired)
        return key
    }

    private fun generate(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).setIsStrongBoxBacked(strongBox)
            .setUserAuthenticationRequired(false).setUnlockedDeviceRequired(false).build()
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
    }

    private fun sync(directory: File) {
        val descriptor = Os.open(directory.path, OsConstants.O_RDONLY or OsConstants.O_CLOEXEC, 0)
        try { Os.fsync(descriptor) } finally { Os.close(descriptor) }
    }
}
