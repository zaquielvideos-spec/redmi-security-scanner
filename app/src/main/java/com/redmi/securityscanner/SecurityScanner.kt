package com.redmi.securityscanner

import android.app.ActivityManager
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import android.text.TextUtils
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/** Auditoria local, somente leitura, usando APIs públicas do Android. */
object SecurityScanner {
    private val remoteIndicators = listOf(
        "com.anydesk", "com.teamviewer", "com.rsupport", "com.airdroid",
        "com.sand.airdroid", "com.rustdesk", "com.supremo", "com.splashtop",
        "com.zoho.assist", "com.microsoft.rdc", "com.google.chromeremotedesktop",
        "com.realvnc", "com.tightvnc", "com.remotepc", "com.isl",
    )
    private val remoteNameIndicators = listOf(
        "anydesk", "teamviewer", "quick support", "quicksupport", "rustdesk",
        "airdroid", "airmirror", "supremo", "splashtop", "zoho assist",
        "remote desktop", "vnc viewer", "remote access", "remotepc", "isl light",
    )
    private val sensitivePermissions = setOf(
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
    )

    fun scan(context: Context): String {
        val pm = context.packageManager
        val apps = try { pm.getInstalledApplications(PackageManager.GET_META_DATA) } catch (_: Exception) { emptyList() }
        val enabledAccessibility = readEnabledAccessibilityPackages(context)
        val admins = readActiveAdmins(context)
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val findings = JSONArray()
        val appRows = JSONArray()
        var remoteCount = 0
        var overlayCount = 0
        var accessibilityCount = 0
        var riskHigh = 0
        var riskMedium = 0

        for (app in apps) {
            val pkg = app.packageName ?: continue
            if (pkg == context.packageName) continue
            val label = try { pm.getApplicationLabel(app).toString() } catch (_: Exception) { pkg }
            val lowerPkg = pkg.lowercase(Locale.ROOT)
            val lowerLabel = label.lowercase(Locale.ROOT)
            val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isRemote = remoteIndicators.any { lowerPkg.contains(it) } || remoteNameIndicators.any { lowerLabel.contains(it) }
            val isAccessibility = enabledAccessibility.contains(pkg)
            val requested = try {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS).requestedPermissions?.toList() ?: emptyList()
            } catch (_: Exception) { emptyList() }
            val requestedSensitive = requested.filter { sensitivePermissions.contains(it) }
            val overlayDeclared = requested.contains("android.permission.SYSTEM_ALERT_WINDOW")
            val overlayAllowed = overlayDeclared && hasOverlayAccess(appOps, app.uid, pkg)
            val isAdmin = admins.contains(pkg)

            val reasons = JSONArray()
            var level = "low"
            if (isRemote) {
                remoteCount++
                reasons.put("Nome ou identificador corresponde a uma ferramenta conhecida de acesso remoto; confirme se você a instalou e reconhece.")
                level = "medium"
            }
            if (isAccessibility) {
                accessibilityCount++
                reasons.put("Possui um serviço de acessibilidade habilitado. Esse acesso pode observar ou interagir com a tela; confirme se é esperado.")
                level = "high"
            }
            if (overlayAllowed) {
                overlayCount++
                reasons.put("Tem permissão efetiva para aparecer sobre outros aplicativos.")
                if (level != "high") level = "medium"
            }
            if (isAdmin) {
                reasons.put("Está ativo como administrador do dispositivo e pode ter poderes de gerenciamento.")
                level = "high"
            }
            if (reasons.length() > 0) {
                if (level == "high") riskHigh++ else riskMedium++
                findings.put(JSONObject()
                    .put("packageName", pkg)
                    .put("appName", label)
                    .put("risk", level)
                    .put("systemApp", isSystem)
                    .put("remoteToolMatch", isRemote)
                    .put("accessibilityEnabled", isAccessibility)
                    .put("overlayAllowed", overlayAllowed)
                    .put("deviceAdmin", isAdmin)
                    .put("reasons", reasons)
                    .put("requestedSensitivePermissions", JSONArray(requestedSensitive)))
            }
            appRows.put(JSONObject()
                .put("packageName", pkg)
                .put("appName", label)
                .put("systemApp", isSystem)
                .put("remoteToolMatch", isRemote)
                .put("accessibilityEnabled", isAccessibility)
                .put("overlayAllowed", overlayAllowed)
                .put("deviceAdmin", isAdmin))
        }

        val vpnActive = isVpnActive(context)
        val vpnFinding = JSONObject()
            .put("active", vpnActive)
            .put("note", if (vpnActive) "O Android informa uma conexão VPN ativa. Isso não identifica, por si só, atividade maliciosa." else "Nenhuma conexão VPN ativa foi detectada neste momento.")

        return JSONObject()
            .put("scanVersion", 1)
            .put("scannedAt", System.currentTimeMillis())
            .put("device", JSONObject()
                .put("manufacturer", Build.MANUFACTURER)
                .put("model", Build.MODEL)
                .put("androidVersion", Build.VERSION.RELEASE)
                .put("sdkInt", Build.VERSION.SDK_INT))
            .put("summary", JSONObject()
                .put("installedAppsVisible", appRows.length())
                .put("findings", findings.length())
                .put("remoteToolMatches", remoteCount)
                .put("accessibilityServicesEnabled", accessibilityCount)
                .put("appsWithOverlayAccess", overlayCount)
                .put("highRiskFindings", riskHigh)
                .put("mediumRiskFindings", riskMedium))
            .put("vpn", vpnFinding)
            .put("findings", findings)
            .put("apps", appRows)
            .put("limitations", JSONArray()
                .put("A correspondência por nome/pacote é um indicador, não prova de comportamento malicioso.")
                .put("O Android não permite que um app comum leia o conteúdo de outros apps nem detecte toda captura de tela em andamento.")
                .put("A lista depende das informações que a versão do Android e o fabricante disponibilizam."))
            .toString()
    }

    fun openAppSettings(context: Context, packageName: String): Boolean {
        if (packageName.isBlank() || packageName == context.packageName) return false
        return try {
            val intent = android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(android.net.Uri.parse("package:$packageName"))
                .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        } catch (_: Exception) { false }
    }

    private fun readEnabledAccessibilityPackages(context: Context): Set<String> {
        val raw = try { Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) } catch (_: Exception) { null }
        if (raw.isNullOrBlank()) return emptySet()
        return raw.split(':').mapNotNull { entry ->
            try { android.content.ComponentName.unflattenFromString(entry)?.packageName } catch (_: Exception) { null }
        }.toSet()
    }

    private fun readActiveAdmins(context: Context): Set<String> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        return try { dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet() } catch (_: Exception) { emptySet() }
    }

    private fun hasOverlayAccess(appOps: AppOpsManager, uid: Int, packageName: String): Boolean {
        return try {
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, packageName)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, packageName)
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Exception) { false }
    }

    private fun isVpnActive(context: Context): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.allNetworks.any { network ->
                cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
        } catch (_: Exception) { false }
    }
}
