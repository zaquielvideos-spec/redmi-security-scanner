package com.redmi.securityscanner

import android.Manifest
import android.app.Activity
import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject

/**
 * Lê o estado real de cada permissão com as APIs públicas do Android.
 * Os ids são os mesmos de src/lib/permissions/catalog.ts na interface.
 * Nada aqui usa root, reflexão em APIs ocultas ou qualquer forma de contornar o sistema.
 */
object PermissionChecker {

    enum class Status(val wire: String) {
        GRANTED("granted"), DENIED("denied"), UNAVAILABLE("unavailable")
    }

    /** Como o usuário concede: diálogo do sistema, tela de configurações ou nada (instalação). */
    sealed interface Grant {
        data class Runtime(val permission: String) : Grant
        data class Screen(val intents: List<Intent>) : Grant
        data object None : Grant
    }

    val ids = listOf(
        "installed_apps", "usage_stats", "all_files", "legacy_storage",
        "location_wifi", "network_state", "notifications", "battery",
    )

    private const val PREFS = "permission_requests"

    fun status(context: Context, id: String): Status {
        val sdk = Build.VERSION.SDK_INT
        return when (id) {
            "installed_apps" ->
                if (sdk < Build.VERSION_CODES.R) Status.UNAVAILABLE
                else selfCheck(context, Manifest.permission.QUERY_ALL_PACKAGES)

            "usage_stats" -> if (hasUsageAccess(context)) Status.GRANTED else Status.DENIED

            "all_files" ->
                if (sdk < Build.VERSION_CODES.R) Status.UNAVAILABLE
                else if (Environment.isExternalStorageManager()) Status.GRANTED
                else Status.DENIED

            "legacy_storage" ->
                if (sdk > Build.VERSION_CODES.Q) Status.UNAVAILABLE
                else selfCheck(context, Manifest.permission.READ_EXTERNAL_STORAGE)

            "location_wifi" -> selfCheck(context, Manifest.permission.ACCESS_FINE_LOCATION)

            "network_state" -> {
                val network = selfCheck(context, Manifest.permission.ACCESS_NETWORK_STATE)
                val wifi = selfCheck(context, Manifest.permission.ACCESS_WIFI_STATE)
                if (network == Status.GRANTED && wifi == Status.GRANTED) Status.GRANTED
                else Status.DENIED
            }

            "notifications" ->
                if (NotificationManagerCompat.from(context).areNotificationsEnabled()) Status.GRANTED
                else Status.DENIED

            "battery" -> {
                val power = context.getSystemService(Context.POWER_SERVICE) as PowerManager
                if (power.isIgnoringBatteryOptimizations(context.packageName)) Status.GRANTED
                else Status.DENIED
            }

            else -> Status.UNAVAILABLE
        }
    }

    fun grant(context: Context, id: String): Grant {
        val sdk = Build.VERSION.SDK_INT
        val pkg = Uri.parse("package:${context.packageName}")
        return when (id) {
            "usage_stats" -> Grant.Screen(listOf(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)))

            "all_files" ->
                if (sdk >= Build.VERSION_CODES.R) Grant.Screen(
                    listOf(
                        Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, pkg),
                        Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION),
                    )
                ) else Grant.None

            "legacy_storage" ->
                if (sdk <= Build.VERSION_CODES.Q) Grant.Runtime(Manifest.permission.READ_EXTERNAL_STORAGE)
                else Grant.None

            "location_wifi" -> Grant.Runtime(Manifest.permission.ACCESS_FINE_LOCATION)

            "notifications" ->
                if (sdk >= Build.VERSION_CODES.TIRAMISU) Grant.Runtime(Manifest.permission.POST_NOTIFICATIONS)
                else Grant.Screen(
                    listOf(
                        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                    )
                )

            "battery" -> Grant.Screen(
                listOf(
                    Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, pkg),
                    Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                )
            )

            // installed_apps e network_state são concedidas na instalação: não há o que abrir.
            else -> Grant.None
        }
    }

    fun appSettingsIntent(context: Context): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))

    /** O Android não informa "negada para sempre"; deduz-se de: já pedida, negada e sem direito a novo diálogo. */
    fun isPermanentlyDenied(activity: Activity, id: String): Boolean {
        val runtime = grant(activity, id) as? Grant.Runtime ?: return false
        if (status(activity, id) != Status.DENIED) return false
        val asked = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(id, false)
        return asked && !ActivityCompat.shouldShowRequestPermissionRationale(activity, runtime.permission)
    }

    fun markAsked(context: Context, id: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(id, true).apply()
    }

    fun snapshot(activity: Activity): String {
        val permissions = JSONObject()
        for (id in ids) {
            permissions.put(
                id,
                JSONObject()
                    .put("status", status(activity, id).wire)
                    .put("permanentlyDenied", isPermanentlyDenied(activity, id)),
            )
        }
        return JSONObject()
            .put("sdkInt", Build.VERSION.SDK_INT)
            .put("androidRelease", Build.VERSION.RELEASE)
            .put("manufacturer", Build.MANUFACTURER.replaceFirstChar { it.uppercase() })
            .put("model", Build.MODEL)
            .put("permissions", permissions)
            .toString()
    }

    private fun selfCheck(context: Context, permission: String): Status =
        if (ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED) {
            Status.GRANTED
        } else {
            Status.DENIED
        }

    private fun hasUsageAccess(context: Context): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName,
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName,
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }
}
