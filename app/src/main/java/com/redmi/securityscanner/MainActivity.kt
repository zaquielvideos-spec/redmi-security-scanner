package com.redmi.securityscanner

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

class MainActivity : ComponentActivity() {

    private lateinit var webView: WebView
    private val scannerUri: Uri = Uri.parse(BuildConfig.SCANNER_URL)

    private val runtimeRequest =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { notifyPermissionsChanged() }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            webViewClient = object : WebViewClient() {
                // A ponte só fica ao alcance da interface do scanner: qualquer outro endereço abre no navegador.
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    val target = request.url
                    if (target.scheme == "https" && target.host == scannerUri.host) return false
                    openExternally(Intent(Intent.ACTION_VIEW, target))
                    return true
                }
            }
            addJavascriptInterface(PermissionBridge(this@MainActivity), "RedmiSecurityBridge")
        }

        ViewCompat.setOnApplyWindowInsetsListener(webView) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        setContentView(webView)
        if (savedInstanceState == null) webView.loadUrl(BuildConfig.SCANNER_URL)
    }

    override fun onResume() {
        super.onResume()
        // Ao voltar de uma tela de configurações, a interface refaz a verificação.
        notifyPermissionsChanged()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        webView.saveState(outState)
    }

    override fun onRestoreInstanceState(savedInstanceState: Bundle) {
        super.onRestoreInstanceState(savedInstanceState)
        webView.restoreState(savedInstanceState)
    }

    fun requestPermissionById(id: String) {
        when (val grant = PermissionChecker.grant(this, id)) {
            is PermissionChecker.Grant.Runtime ->
                if (PermissionChecker.isPermanentlyDenied(this, id)) {
                    // O Android não mostra mais o diálogo: o único caminho é a tela do app nas configurações.
                    openExternally(PermissionChecker.appSettingsIntent(this))
                } else {
                    PermissionChecker.markAsked(this, id)
                    runtimeRequest.launch(grant.permission)
                }

            is PermissionChecker.Grant.Screen -> {
                val opened = grant.intents.any { openExternally(it) }
                if (!opened) openExternally(PermissionChecker.appSettingsIntent(this))
            }

            PermissionChecker.Grant.None -> Unit
        }
    }

    private fun openExternally(intent: Intent): Boolean =
        try {
            startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        }

    private fun notifyPermissionsChanged() {
        if (!::webView.isInitialized) return
        webView.evaluateJavascript(
            "window.dispatchEvent(new Event('redmi-permissions-changed'))", null,
        )
    }
}
