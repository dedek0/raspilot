# Módulo de instrumentação

Módulo compatível com a API Xposed (`IXposedHookLoadPackage`) usado pelo
RASPilot para medir proteções anti-hook, anti-root, anti-tampering,
anti-emulador e proxy/VPN **sem** instrumentação externa: o app roda com
o framework de hooking do próprio dispositivo, que é o ambiente que a
proteção fiscaliza.

## Layout

```text
instrumentation/
├── __init__.py             # API pública (XposedManager, ModuleConfig)
├── manager.py              # preparação, escopo, execução e evidência
├── build.sh                # compila o APK (aapt2/d8/apksigner)
├── setup_toolchain.sh      # instala SDK + JDK em ~/Android
├── requirements.txt        # requisitos do toolchain
└── xposed/
    ├── AndroidManifest.xml
    ├── assets/xposed_init
    ├── api/                # stubs da API Xposed (compilação)
    └── src/com/raspilot/module/
        ├── RaspilotModule.java
        ├── RaspilotConfig.java
        ├── RaspilotBaked.java
        ├── HookShield.java
        ├── RootShield.java
        ├── TamperShield.java
        ├── EmulatorShield.java
        ├── ProxyShield.java
        ├── TlsShield.java
        ├── Evidence.java
        ├── SilentProcess.java
        └── SilentOutputStream.java
```

## Requisitos

O módulo é um APK Android e não tem dependências pip. O build exige:

| Requisito | Versão | Origem |
|---|---|---|
| Android SDK `build-tools` | >= 34 | `sdkmanager` |
| Android SDK `platform` | android-33+ | `sdkmanager` |
| JDK | 17+ (`javac`, `jar`, `keytool`) | Temurin/OpenJDK |

```bash
./instrumentation/setup_toolchain.sh

export ANDROID_HOME="$HOME/Android"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export JAVA_HOME="$ANDROID_HOME/jdk"
export PATH="$ANDROID_HOME/platform-tools:$JAVA_HOME/bin:$PATH"
```

Sem o toolchain o RASPilot continua funcionando com o método `frida`
(`--hook-method`, `--proxy-method`, `--emulator-method`).

## Build

```bash
./instrumentation/build.sh \
  --hook bypass --root bypass --tamper bypass --emu off --proxy bypass \
  --target com.example.app --label bypass
```

Opções: `--hook off|observe|bypass`, `--root off|observe|bypass`,
`--tamper off|observe|bypass`, `--emu off|observe|probe|mask`,
`--proxy off|observe|probe|bypass`, `--target`, `--label`, `--out`.

`RootShield` é compilado em todas as builds; `--root` define apenas o
padrão embutido. O modo real é aplicado em runtime, então não é preciso
reinstalar o APK para trocar de fase.

O APK é cacheado por hash dos fontes + `build.sh`. `observe`, `bypass`,
`probe` e `mask` não entram na chave; builds antigos são removidos.

## Configuração em runtime

```text
persist.raspilot.module.config = hook=<modo>;root=<modo>;tamper=<modo>;emu=<modo>;proxy=<modo>;target=<pacote>;label=<rótulo>
```

Sem a propriedade, valem os valores compilados no APK.

## Evidência

Eventos no logcat com a tag `RASPilotModule`:

```text
RASPilotModule: EVT|<tipo>|<canal>|<método>|<detalhe>
```

Tipos: `observe` (consulta do app), `neutralize` (consulta neutralizada),
`spoof` (valor aplicado), `ready` (módulo carregado), `probe` (sonda
ativa), `context` (registro sem veredito) e `error`.

`probe-installed` prova que a camada foi instalada; `bypass-verified`
indica mapa oculto; `bypass-incomplete` indica artefatos ainda visíveis.

## Cobertura

Anti-hook: `Class.forName`, `ClassLoader.loadClass`, `File.exists` e
variantes, `Runtime.exec`, `ProcessBuilder.start`,
`System.getProperty`/`getenv`, `SystemProperties.get`,
`PackageManager.getPackageInfo`, listagens de pacotes/processos, stack
traces e `File.list/listFiles`.

Root: paths de `su`/Magisk/KernelSU/APatch, `Runtime.exec`,
`ProcessBuilder`, props de root, pacotes de root e métodos RootBeer.

Tamper: `PackageManager.getPackageInfo` do pacote alvo e
`checkSignatures`; só atua quando a leitura de assinatura é solicitada
(flags/`signingInfo`). Cobre API 33 `PackageInfoFlags` e variantes.

Emulador: `Build`, `SystemProperties.get`, `TelephonyManager`,
`Settings.Secure`, `File.exists`, `Os.stat/access` e `File.*`; máscara
adaptativa mantém valores reais em device físico.

Proxy/VPN: `System.getProperty/getenv`, `ProxySelector`,
`android.net.Proxy`, `LinkProperties`, `NetworkCapabilities`,
`Settings`, `NetworkInterface`, `VpnService` e rotas nativas.

TLS (proxy bypass): `SSLContext.init`, `TrustManagerFactory`,
`X509TrustManagerExtensions`, Conscrypt, `CertificatePinner` (OkHttp e
`com.android.okhttp`), `HostnameVerifier` e
`WebViewClient.onReceivedSslError`.

Código puramente nativo (sem passar por Java) não é coberto pelo módulo.
O relatório expõe a limitação em `coverage.not_covered` e lista artefatos
do framework ainda visíveis.
