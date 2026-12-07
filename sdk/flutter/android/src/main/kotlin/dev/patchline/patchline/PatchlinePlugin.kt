package dev.patchline.patchline

import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import java.io.File

/** Exposes [PatchStore] to the Dart side of the SDK. */
class PatchlinePlugin : FlutterPlugin, MethodCallHandler {
    private lateinit var channel: MethodChannel
    private lateinit var store: PatchStore

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        store = PatchStore(binding.applicationContext)
        channel = MethodChannel(binding.binaryMessenger, "patchline")
        channel.setMethodCallHandler(this)
    }

    override fun onMethodCall(call: MethodCall, result: Result) {
        try {
            when (call.method) {
                "getInfo" -> result.success(store.info(PatchlineBoot.runningPatch))
                "markLaunchOk" -> { store.markLaunchOk(PatchlineBoot.runningPatch); result.success(null) }
                "ackLaunchOk" -> { store.ackLaunchOk(); result.success(null) }
                "ackFailure" -> { store.ackFailure(); result.success(null) }
                "uninstall" -> { store.uninstall(); result.success(null) }
                "verifyMldsa65" -> {
                    val publicKey = call.argument<ByteArray>("public_key")
                    val message = call.argument<ByteArray>("message")
                    val signature = call.argument<ByteArray>("signature")
                    result.success(
                        publicKey != null && message != null && signature != null &&
                            MldsaVerifier.verify(publicKey, message, signature)
                    )
                }
                "install" -> {
                    val number = call.argument<Int>("number")
                    val path = call.argument<String>("path")
                    if (number == null || path == null) {
                        result.error("bad_args", "install needs number and path", null)
                        return
                    }
                    store.install(number, File(path))
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        } catch (e: Exception) {
            result.error("patchline", e.message, null)
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
    }
}
