package dev.patchline.patchline

import android.app.Activity
import android.app.Application
import android.content.Context
import android.os.Bundle
import io.flutter.FlutterInjector
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterShellArgs

/**
 * Hooks an installed patch into Flutter's start-up.
 *
 * The preferred hook is the application: either use [PatchlineApplication]
 * as the manifest's `android:name`, or call [init] first thing in your own
 * `Application.onCreate`. It covers every Flutter engine in the process,
 * including ones started in the background by plugins.
 *
 * An app that cannot touch its Application can hook the activity instead:
 *
 *     class MainActivity : FlutterActivity() {
 *         override fun getFlutterShellArgs(): FlutterShellArgs =
 *             PatchlineBoot.apply(this, super.getFlutterShellArgs())
 *     }
 *
 * That only covers a process whose first engine belongs to that activity.
 *
 * The Flutter loader puts a library passed this way ahead of the bundled
 * `libapp.so` and falls back to the bundled one if it cannot be loaded.
 */
object PatchlineBoot {
    private var resolved = false
    private var boot: PatchStore.Boot? = null
    private var loaded = 0
    private var launchCounted = false

    /** The patch whose code this process is running, or 0 for the store build. */
    @JvmStatic
    val runningPatch: Int
        @Synchronized get() = loaded

    // The decision is made once per process: every hook must agree on it.
    @Synchronized
    private fun resolve(context: Context): PatchStore.Boot? {
        if (!resolved) {
            resolved = true
            boot = try {
                PatchStore(context).resolveBoot()
            } catch (e: Exception) {
                null // never let patch bookkeeping stop the app from starting
            }
        }
        return boot
    }

    private fun flag(boot: PatchStore.Boot) = "--aot-shared-library-name=${boot.path}"

    /** Application hook. Call on the main thread from `Application.onCreate`. */
    @JvmStatic
    fun init(application: Application) {
        application.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            // Runs inside Activity.onCreate, before the activity builds its engine.
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
                if (activity is FlutterActivity || activity is FlutterFragmentActivity) noteLaunch(activity)
            }
            override fun onActivityStarted(activity: Activity) {}
            override fun onActivityResumed(activity: Activity) {}
            override fun onActivityPaused(activity: Activity) {}
            override fun onActivityStopped(activity: Activity) {}
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
            override fun onActivityDestroyed(activity: Activity) {}
        })
        val boot = resolve(application) ?: return
        try {
            val loader = FlutterInjector.instance().flutterLoader()
            if (loader.initialized()) return // someone initialised Flutter before us; the store build is loaded
            loader.startInitialization(application)
            loader.ensureInitializationComplete(application, arrayOf(flag(boot)))
            synchronized(this) { loaded = boot.number }
        } catch (e: Exception) {
            // Flutter will initialise itself later, without the patch.
        }
    }

    /** Activity hook; see the class comment. */
    @JvmStatic
    fun apply(context: Context, args: FlutterShellArgs): FlutterShellArgs {
        val boot = resolve(context)
        if (boot != null && runningPatch == 0) {
            // The flag only takes effect if the loader has not been initialised yet.
            val fresh = try {
                !FlutterInjector.instance().flutterLoader().initialized()
            } catch (e: Exception) {
                false
            }
            if (fresh) {
                args.add(flag(boot))
                synchronized(this) { loaded = boot.number }
            }
        }
        noteLaunch(context)
        return args
    }

    /**
     * Counts this process as one launch of the app's UI. Called by the hooks
     * above; call it yourself only if your Flutter UI lives in an activity that
     * is neither a FlutterActivity nor a FlutterFragmentActivity.
     */
    @JvmStatic
    fun noteLaunch(context: Context) {
        val number = synchronized(this) {
            if (launchCounted) return
            launchCounted = true
            loaded
        }
        if (number == 0) return
        try {
            PatchStore(context).noteLaunch(number)
        } catch (e: Exception) {
        }
    }
}

/** An Application that loads patches. Set it as `android:name` in the manifest. */
open class PatchlineApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        PatchlineBoot.init(this)
    }
}
