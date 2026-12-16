package com.redmi.securityscanner

import android.webkit.JavascriptInterface

/** Ponte local entre a interface Lovable e as auditorias Android permitidas. */
class PermissionBridge(private val activity: MainActivity) {

    @JavascriptInterface
    fun getSnapshot(): String = PermissionChecker.snapshot(activity)

    @JavascriptInterface
    fun requestPermission(id: String) {
        if (id !in PermissionChecker.ids) return
        activity.runOnUiThread { activity.requestPermissionById(id) }
    }

    /** Executa uma auditoria local dos apps visíveis ao Android e devolve JSON. */
    @JavascriptInterface
    fun runSecurityScan(): String = SecurityScanner.scan(activity)

    /** Abre a tela oficial de detalhes do pacote selecionado pelo usuário. */
    @JavascriptInterface
    fun openAppSettings(packageName: String): Boolean {
        activity.runOnUiThread { SecurityScanner.openAppSettings(activity, packageName) }
        // A abertura ocorre na thread principal; true significa que a solicitação foi encaminhada.
        return true
    }
}
