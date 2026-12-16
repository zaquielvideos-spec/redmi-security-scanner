package com.redmi.securityscanner

import android.webkit.JavascriptInterface

/**
 * Exposta à interface como window.RedmiSecurityBridge.
 * Só lê o estado das permissões e abre telas oficiais de autorização; não devolve dados pessoais.
 */
class PermissionBridge(private val activity: MainActivity) {

    @JavascriptInterface
    fun getSnapshot(): String = PermissionChecker.snapshot(activity)

    @JavascriptInterface
    fun requestPermission(id: String) {
        if (id !in PermissionChecker.ids) return
        activity.runOnUiThread { activity.requestPermissionById(id) }
    }
}
