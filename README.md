# Redmi Security Scanner — app Android (Kotlin)

App nativo que abre a interface publicada e faz as verificações reais de permissão.

## Como montar

1. Publique a interface no Lovable e copie o endereço publicado.
2. Em `gradle.properties`, descomente a linha `scannerUrl=` e cole o endereço (com `https://`).
3. Abra esta pasta no Android Studio (Ladybug ou mais novo) e deixe o Gradle sincronizar.
4. Rode em um aparelho ou emulador com Android 8.0 (API 26) ou superior.

## Arquivos

- `PermissionChecker.kt` — lê o estado de cada permissão e define a tela oficial que a concede.
- `PermissionBridge.kt` — o que a interface pode chamar: `getSnapshot()` e `requestPermission(id)`.
- `MainActivity.kt` — WebView, diálogos de permissão e aviso à interface ao voltar das configurações.
- `AndroidManifest.xml` — as permissões declaradas, agrupadas por funcionalidade.

## Limites

- Sem root, sem APIs ocultas, sem serviço de acessibilidade, sem leitura de dados de outros apps.
- A ponte só responde à interface no endereço configurado; outros links abrem no navegador.

## Google Play

`QUERY_ALL_PACKAGES`, `MANAGE_EXTERNAL_STORAGE` e `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` exigem
declaração de uso no Play Console. Apps de segurança são um uso previsto, mas a aprovação é do Google.

## Estado

Este código não foi compilado nem testado em aparelho no ambiente onde foi escrito.
