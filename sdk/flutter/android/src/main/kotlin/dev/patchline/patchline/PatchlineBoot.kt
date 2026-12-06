package dev.patchline.patchline

import android.content.Context
import io.flutter.embedding.engine.FlutterShellArgs

/**
 * Hooks an installed patch into Flutter's start-up. Call from the host
 * activity:
 *
 *     class MainActivity : FlutterActivity() {
 *         override fun getFlutterShellArgs(): FlutterShellArgs =
 *             PatchlineBoot.apply(this, super.getFlutterShellArgs())
 *     }
 *
 * The Flutter loader puts a library passed this way ahead of the bundled
 * `libapp.so` and falls back to the bundled one if it cannot be loaded.
 */
object PatchlineBoot {
    @JvmStatic
    fun apply(context: Context, args: FlutterShellArgs): FlutterShellArgs {
        val path = try {
            PatchStore(context).bootLibraryPath()
        } catch (e: Exception) {
            null // never let patch bookkeeping stop the app from starting
        }
        if (path != null) {
            args.add("--aot-shared-library-name=$path")
        }
        return args
    }
}
