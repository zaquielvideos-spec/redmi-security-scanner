# Redmi Security Scanner — Android nativo

Este projeto abre a interface publicada no Lovable e expõe uma ponte JavaScript para consultas reais, locais e somente de leitura do Android.

## Funções nativas disponíveis

A interface carregada no WebView pode usar `window.RedmiSecurityBridge`:

- `getSnapshot()` — estado das permissões do próprio scanner.
- `requestPermission(id)` — abre a tela oficial de autorização correspondente.
- `runSecurityScan()` — retorna JSON com inventário de apps visíveis, correspondências de ferramentas remotas conhecidas, serviços de acessibilidade habilitados, acesso de sobreposição, administradores ativos, estado de VPN e indicadores de risco.
- `openAppSettings(packageName)` — solicita abertura da tela oficial de detalhes do aplicativo escolhido.

Exemplo de integração na interface Lovable:

```javascript
function runNativeSecurityScan() {
  const bridge = window.RedmiSecurityBridge;
  if (!bridge?.runSecurityScan) {
    return { available: false, message: 'Varredura nativa disponível somente no APK Android.' };
  }
  try {
    return { available: true, data: JSON.parse(bridge.runSecurityScan()) };
  } catch (error) {
    return { available: false, message: 'Não foi possível executar a auditoria nativa.' };
  }
}
```

A interface Lovable precisa chamar essa função no botão “Iniciar varredura” e renderizar `data.summary`, `data.findings`, `data.apps` e `data.vpn`. Apenas adicionar a ponte nativa não altera automaticamente os componentes da página web.

## Compilar APK via GitHub Actions

O workflow `.github/workflows/build-apk.yml` compila `app-debug.apk` e publica o artefato para download. A propriedade `scannerUrl` em `gradle.properties` aponta para a interface publicada.

## Limitações importantes

- A auditoria usa APIs públicas e não faz root, exploração, interceptação de tráfego ou leitura do conteúdo de outros aplicativos.
- `QUERY_ALL_PACKAGES` permite consultar os pacotes instalados conforme as regras da versão Android/dispositivo; a disponibilidade pode variar.
- A detecção de ferramentas remotas usa nomes e identificadores conhecidos. Uma correspondência não prova abuso e pode gerar falsos positivos; apps renomeados ou desconhecidos podem não ser detectados.
- Acessibilidade habilitada, sobreposição autorizada e administrador ativo são indicadores para revisão, não prova de malware.
- O estado de VPN indica somente se existe transporte VPN ativo; não identifica necessariamente o aplicativo responsável.
- Um app comum não consegue detectar toda captura de tela ou sessão de controle remoto em andamento, nem inspecionar livremente dados privados de outros apps.
- A lista de aplicativos e os resultados são processados localmente e não são enviados pelo código nativo a um servidor.

## Configuração

A URL publicada está em `gradle.properties` (`scannerUrl=https://redmi-safety-scout.lovable.app/`). O projeto usa Java 17, Android Gradle Plugin 8.7.3 e Kotlin 2.0.21.
