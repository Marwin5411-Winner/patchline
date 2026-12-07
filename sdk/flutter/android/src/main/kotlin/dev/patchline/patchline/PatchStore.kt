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
        var okSeen: Int = 0,
        var unreportedOk: Int = 0,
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
                okSeen = json.optInt("ok_seen"),
                unreportedOk = json.optInt("unreported_ok"),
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
            .put("ok_seen", state.okSeen)
            .put("unreported_ok", state.unreportedOk)
        val tmp = File(root, "state.json.tmp")
        tmp.writeText(json.toString())
        if (!tmp.renameTo(stateFile)) {
            stateFile.delete()
            tmp.renameTo(stateFile)
        }
    }

    /** The patch a process should load: its number and library path. */
    class Boot(val number: Int, val path: String)

    /**
     * Decides what this process loads. Returns null for the store build.
     *
     * A patch that has been launched [MAX_BOOT_ATTEMPTS] times without the app
     * reporting a good launch is treated as crashing: it is removed here and
     * never installed again on this device. This does not count a launch;
     * [noteLaunch] does.
     */
    @Synchronized
    fun resolveBoot(): Boot? {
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
        return Boot(state.current, lib.canonicalPath)
    }

    /**
     * Counts one launch of the app's UI with patch [number] loaded.
     * [markLaunchOk] clears the count.
     */
    @Synchronized
    fun noteLaunch(number: Int) {
        val state = load()
        if (number == 0 || state.current != number) return
        state.bootAttempts++
        save(state)
    }

    @Synchronized
    fun markLaunchOk(running: Int) {
        val state = load()
        var changed = false
        if (state.bootAttempts != 0) {
            state.bootAttempts = 0
            changed = true
        }
        // The first good launch of each patch is reported to the server once.
        if (running != 0 && running == state.current && state.okSeen != running) {
            state.okSeen = running
            state.unreportedOk = running
            changed = true
        }
        if (changed) save(state)
    }

    @Synchronized
    fun ackLaunchOk() {
        val state = load()
        if (state.unreportedOk != 0) {
            state.unreportedOk = 0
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
        target.setReadOnly()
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
    fun info(running: Int): Map<String, Any> {
        val state = load()
        save(state) // persists a newly generated client id
        tmpDir.mkdirs()
        return mapOf(
            "release_version" to state.releaseVersion,
            "client_id" to state.clientId,
            "arch" to arch,
            "current" to state.current,
            "running" to running,
            "unreported_ok" to state.unreportedOk,
            "bad" to state.bad.sorted(),
            "unreported_failure" to state.unreportedFailure,
            "tmp_dir" to tmpDir.absolutePath,
        )
    }

    companion object {
        const val MAX_BOOT_ATTEMPTS = 3
    }
}
