package dev.patchline.patchline

import android.content.Context
import android.os.Build
import android.os.Process
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

/**
 * On-device patch state. Everything lives under `filesDir/patchline`:
 *
 *     state.json
 *     patches/<number>/libapp.so
 *     tmp/                      downloads in progress
 *
 * The library must stay under `filesDir` and end in `.so`: the Flutter loader
 * refuses any other location for `--aot-shared-library-name`.
 */
class PatchStore(context: Context) {
    private val appContext = context.applicationContext
    private val root = File(appContext.filesDir, "patchline")
    private val stateFile = File(root, "state.json")
    private val patchesDir = File(root, "patches")
    val tmpDir = File(root, "tmp")

    private class State(
        var releaseVersion: String,
        var clientId: String,
        var current: Int = 0,
        var bootAttempts: Int = 0,
        val bad: MutableSet<Int> = mutableSetOf(),
        var unreportedFailure: Int = 0,
    )

    /** The store build's version in Flutter's `name+code` form, e.g. `1.4.2+57`. */
    val releaseVersion: String by lazy {
        val info = appContext.packageManager.getPackageInfo(appContext.packageName, 0)
        @Suppress("DEPRECATION")
        val code = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
        "${info.versionName}+$code"
    }

    val arch: String
        get() {
            val abi = Build.SUPPORTED_ABIS.firstOrNull { it.contains("64") == Process.is64Bit() }
                ?: Build.SUPPORTED_ABIS.first()
            return when (abi) {
                "arm64-v8a" -> "arm64"
                "armeabi-v7a" -> "arm"
                "x86_64" -> "x64"
                else -> abi.replace(Regex("[^A-Za-z0-9_-]"), "_")
            }
        }

    private fun libraryFile(number: Int) = File(File(patchesDir, number.toString()), "libapp.so")

    /**
     * Reads the state. A patch belongs to exactly one store build, so when the
     * app has been updated from the store everything installed for the old
     * build is deleted.
     */
    private fun load(): State {
        val fresh = { State(releaseVersion, UUID.randomUUID().toString()) }
        val state = try {
            val json = JSONObject(stateFile.readText())
            val bad = json.optJSONArray("bad") ?: JSONArray()
            State(
                releaseVersion = json.getString("release_version"),
                clientId = json.getString("client_id"),
                current = json.optInt("current"),
                bootAttempts = json.optInt("boot_attempts"),
                bad = (0 until bad.length()).map { bad.getInt(it) }.toMutableSet(),
                unreportedFailure = json.optInt("unreported_failure"),
            )
        } catch (e: Exception) {
            return fresh()
        }
        if (state.releaseVersion != releaseVersion) {
            patchesDir.deleteRecursively()
            return State(releaseVersion, state.clientId)
        }
        return state
    }

    private fun save(state: State) {
        root.mkdirs()
        val json = JSONObject()
            .put("release_version", state.releaseVersion)
            .put("client_id", state.clientId)
            .put("current", state.current)
            .put("boot_attempts", state.bootAttempts)
            .put("bad", JSONArray(state.bad.sorted()))
            .put("unreported_failure", state.unreportedFailure)
        val tmp = File(root, "state.json.tmp")
        tmp.writeText(json.toString())
        if (!tmp.renameTo(stateFile)) {
            stateFile.delete()
            tmp.renameTo(stateFile)
        }
    }

    /**
     * Called once per process before the Flutter engine starts. Returns the
     * patched library to load, or null to run the store build.
     *
     * Each call counts as a boot attempt; [markLaunchOk] clears the count. A
     * patch that is booted [MAX_BOOT_ATTEMPTS] times without the app reporting
     * a good launch is treated as crashing: it is removed and never installed
     * again on this device.
     */
    @Synchronized
    fun bootLibraryPath(): String? {
        val state = load()
        if (state.current == 0) return null
        val lib = libraryFile(state.current)
        if (!lib.isFile) {
            state.current = 0
            state.bootAttempts = 0
            save(state)
            return null
        }
        if (state.bootAttempts >= MAX_BOOT_ATTEMPTS) {
            state.bad.add(state.current)
            state.unreportedFailure = state.current
            patchesDir.deleteRecursively()
            state.current = 0
            state.bootAttempts = 0
            save(state)
            return null
        }
        state.bootAttempts++
        save(state)
        return lib.canonicalPath
    }

    @Synchronized
    fun markLaunchOk() {
        val state = load()
        if (state.bootAttempts != 0) {
            state.bootAttempts = 0
            save(state)
        }
    }

    /**
     * Makes [staged] the patch to load on the next launch. The caller has
     * already checked its digest and signature.
     */
    @Synchronized
    fun install(number: Int, staged: File) {
        val state = load()
        require(number > 0) { "patch number must be positive" }
        require(number !in state.bad) { "patch $number crashed on this device before" }
        require(staged.isFile && staged.canonicalPath.startsWith(tmpDir.canonicalPath + File.separator)) {
            "staged file must be inside the patchline tmp directory"
        }
        val target = libraryFile(number)
        target.parentFile?.deleteRecursively()
        target.parentFile?.mkdirs()
        check(staged.renameTo(target)) { "could not move patch into place" }
        // Switch to the new patch before removing the old one, so a crash here
        // never leaves the state pointing at a deleted file.
        state.current = number
        state.bootAttempts = 0
        save(state)
        patchesDir.listFiles()?.filter { it.name != number.toString() }?.forEach { it.deleteRecursively() }
    }

    /** Returns to the store build on the next launch. */
    @Synchronized
    fun uninstall() {
        val state = load()
        state.current = 0
        state.bootAttempts = 0
        save(state)
        patchesDir.deleteRecursively()
    }

    @Synchronized
    fun ackFailure() {
        val state = load()
        if (state.unreportedFailure != 0) {
            state.unreportedFailure = 0
            save(state)
        }
    }

    @Synchronized
    fun info(): Map<String, Any> {
        val state = load()
        save(state) // persists a newly generated client id
        tmpDir.mkdirs()
        return mapOf(
            "release_version" to state.releaseVersion,
            "client_id" to state.clientId,
            "arch" to arch,
            "current" to state.current,
            "bad" to state.bad.sorted(),
            "unreported_failure" to state.unreportedFailure,
            "tmp_dir" to tmpDir.absolutePath,
        )
    }

    companion object {
        const val MAX_BOOT_ATTEMPTS = 2
    }
}
