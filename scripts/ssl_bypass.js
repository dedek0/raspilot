/*
 * RASPilot — SSL Pinning Bypass universal (script injetado via Frida).
 *
 * Cobre todas as camadas comuns de SSL pinning em apps Android:
 *   1.  Java TrustManager (X509TrustManager via registerClass + SSLContext.init)
 *   2.  HostnameVerifier (HttpsURLConnection + Apache AbstractVerifier)
 *   3.  OkHttp 3/4 CertificatePinner (check(String, List) / check$okhttp),
 *       com retry + enumerateClassLoaders para apps que empacotam o OkHttp
 *       em dex secundário (carregado depois do spawn)
 *   4.  OkHttp CertificateChainCleaner
 *   5.  NetworkSecurityConfig (NetworkSecurityTrustManager, RootTrustManager)
 *   6.  Conscrypt (Platform.checkServerTrusted, TrustManagerImpl.verifyChain)
 *   7.  Apache HttpClient (AbstractVerifier.verify)
 *   8.  WebView (WebViewClient.onReceivedSslError -> proceed)
 *   9.  Native BoringSSL/OpenSSL (SSL_CTX_set_custom_verify, SSL_get_verify_result,
 *       SSL_CTX_set_verify) com captura de host via SSL_get_servername
 *   10. Flutter (libflutter.so — ssl_verify_result e o ber interno)
 *
 * Semântica dos logs (importante para o veredito do check):
 *   - Instalação: "... hookado" / "... indisponível" — diagnóstico, NUNCA
 *     conta como evidência de bypass.
 *   - Interceptação real: "... bypass (host)" / "... interceptado" / com
 *     marcadores em EVIDENCE_MARKERS — só esses comprovam unpinning.
 *
 * Cada bloco é isolado em try/catch e o script é idempotente, para
 * funcionar em múltiplas versões de Android, libs e frameworks.
 *
 * Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
 */

'use strict';

var RASPILOT_STRONG_PIN = (typeof __RASPILOT_STRONG_PIN__ !== 'undefined')
    ? !!__RASPILOT_STRONG_PIN__ : false;

// true = apenas hooks Java (após resume); false = apenas nativos
// (antes do resume, sem bridge Java).
var RASPILOT_JAVA_ONLY = (typeof __RASPILOT_JAVA_ONLY__ !== 'undefined')
    ? __RASPILOT_JAVA_ONLY__
    : false;

// Hosts com validação TLS genérica observada (diagnóstico): TrustManager,
// hostname verifier, CertificateChainCleaner, SSL_get_verify_result.
var tlsHosts = [];

// Hosts em que um caminho PIN-ESPECÍFICO foi neutralizado (evidência
// real de unpinning): OkHttp CertificatePinner, TrustKit, <pin-set>,
// custom_verify nativo, SSL error de WebView e Flutter.
var pinHosts = [];

// Tipos de evidência pin-específica vistos (para relatório/cobertura).
var pinKinds = [];

// Deduplicação de logs de "primeiro disparo" (hooks muito chamados).
var firedOnce = {};

function log(msg) {
    try {
        send({ type: 'ssl-bypass', message: msg });
    } catch (e) { /* host indisponível */ }
}

function logOnce(key, msg) {
    if (firedOnce[key]) { return; }
    firedOnce[key] = true;
    log(msg);
}

// Normaliza host/URL. WebView.getUrl() e SslError.getUrl() entregam uma
// URL completa; SNI entrega só o nome. Guardar sempre o hostname puro
// evita que a URL inteira vire "host" no relatório.
function normalizeHost(value) {
    var host = '';
    try {
        if (value === null || value === undefined) { return ''; }
        host = '' + value;
        var scheme = host.indexOf('://');
        if (scheme !== -1) { host = host.substring(scheme + 3); }
        var slash = host.indexOf('/');
        if (slash !== -1) { host = host.substring(0, slash); }
        var at = host.indexOf('@');
        if (at !== -1) { host = host.substring(at + 1); }
        if (host.charAt(0) !== '[') {
            var colon = host.indexOf(':');
            if (colon !== -1) { host = host.substring(0, colon); }
        }
    } catch (e) { return ''; }
    return host;
}

function sendHost(type, host, kind) {
    try {
        var payload = { type: type, host: host };
        if (kind) { payload.kind = kind; }
        send(payload);
    } catch (e) { /* host indisponível */ }
}

// Sinal de atividade do APP (não de pinning): uma resposta HTTP ou uma
// página WebView concluída prova que o fluxo de rede chegou ao fim. Ele
// corrobora o bypass, mas NUNCA é promovido a evidência pin-específica:
// um app HTTPS sem pinning também produz esse sinal.
var appSignals = [];

function markAppSignal(host, label) {
    var clean = normalizeHost(host);
    var key = (label || 'app-signal') + (clean ? '|' + clean : '');
    if (appSignals.indexOf(key) !== -1) { return; }
    appSignals.push(key);
    try {
        send({ type: 'ssl-app-signal', host: clean, kind: label || 'app-signal' });
    } catch (e) { /* host indisponível */ }
}

// Evidência genérica: observação de TLS, sem afirmar que o pin foi
// contornado. Mantém o canal legado "ssl-bypass-host".
function markTlsHost(host) {
    var clean = normalizeHost(host);
    if (clean && tlsHosts.indexOf(clean) === -1) {
        tlsHosts.push(clean);
        sendHost('ssl-bypass-host', clean);
    }
}

// Evidência pin-específica: só estes hooks podem sustentar sucesso.
// Hostless é registrado como cobertura parcial, mas não conta como
// bypass de um host real.
function markPinHost(host, kind) {
    var clean = normalizeHost(host);
    var label = kind || 'pin';
    var isNewKind = pinKinds.indexOf(label) === -1;
    if (isNewKind) { pinKinds.push(label); }
    markTlsHost(clean);
    if (clean && pinHosts.indexOf(clean) === -1) {
        pinHosts.push(clean);
        sendHost('ssl-bypass-pin', clean, label);
    } else if (!clean && isNewKind) {
        sendHost('ssl-bypass-pin', '', label);
    }
}

// Compatibilidade com chamadas antigas: host genérico.
function markHost(host) { markTlsHost(host); }

// Extrai o hostname real de sockets/engines Conscrypt. NÃO confundir com
// authType: em checkServerTrusted(chain, authType) o 2º argumento é o
// tipo de autenticação (ex: "ECDHE_RSA"), não o host.
function hostFromTlsObject(obj) {
    try {
        if (obj === null || obj === undefined) { return ''; }
        if (typeof obj.getHostname === 'function') {
            return '' + obj.getHostname();
        }
    } catch (e) { /* best-effort */ }
    return '';
}

// ----------------------------------------------------------------------
// Helpers de tipo
// ----------------------------------------------------------------------

// Converte a cadeia de certificados em java.util.List.
//
// A cadeia recebida é um array Java (X509Certificate[]); os métodos que
// devolvem List esperam um List de verdade. Devolver o array faz a
// ponte lançar uma exceção de incompatibilidade, o que entrega um null
// ao app e quebra o handshake em vez de remover a validação.
function chainToList(chain) {
    try {
        // Alguns métodos já recebem uma List (em vez de array) e a
        // devolvem. Converter a lista em uma nova lista vazia apagaria
        // a cadeia e o handshake passaria a falhar por falta de
        // certificados confiáveis.
        if (chain !== null && chain !== undefined &&
                typeof chain.add === 'function') {
            return chain;
        }
        var ArrayList = Java.use('java.util.ArrayList');
        var list = ArrayList.$new();
        if (chain !== null && chain !== undefined) {
            var n = chain.length;
            for (var i = 0; i < n; i++) { list.add(chain[i]); }
        }
        return list;
    } catch (e) {
        return null;
    }
}

// Extrai o host dos argumentos de um método de validação.
//
// O nome do host aparece em argumentos diferentes conforme a
// implementação: em alguns é o terceiro parâmetro (String), em outros
// vem logo depois do authType.
function hostFromChainArgs(args) {
    try {
        for (var i = 1; i < args.length && i < 4; i++) {
            var v = args[i];
            if (v === null || v === undefined) { continue; }
            if (typeof v === 'string' || v instanceof String) {
                var s = '' + v;
                if (s.indexOf('.') !== -1 && s.indexOf('/') === -1 &&
                        s.indexOf(' ') === -1) {
                    return s;
                }
            }
        }
    } catch (e) { /* best-effort */ }
    return '';
}

// Hooka todos os overloads de um método.
//
// O mesmo nome pode existir em várias variantes — a mesma assinatura
// com tipos de retorno diferentes (a variante que devolve a cadeia e a
// que não devolve nada). Hookar apenas uma delas deixa o caminho real
// de pé, e devolver o tipo errado para a variante escolhida quebra a
// chamada. Cada overload recebe a implementação de acordo com o tipo
// de retorno declarado.
function hookAllOverloads(cls, methodName, impl) {
    var hooked = 0;
    try {
        var method = cls[methodName];
        var overloads = method.overloads;
        for (var i = 0; i < overloads.length; i++) {
            (function (ov) {
                var wantsList = ov.returnType === 'Ljava/util/List;' ||
                    ov.returnType === 'Ljava/util/ArrayList;';
                var isVoid = ov.returnType === 'V' || ov.returnType === 'void';
                ov.implementation = function () {
                    var args = Array.prototype.slice.call(arguments);
                    var receiver = this;
                    if (isVoid) {
                        // Método sem retorno: o valor devolvido é
                        // descartado pela ponte, e devolver a cadeia
                        // seria um descompasso entre o que o método
                        // promete e o que entrega.
                        impl(args, receiver);
                        return undefined;
                    }
                    var out = impl(args, receiver);
                    if (wantsList) {
                        var list = (out !== null && out !== undefined &&
                            typeof out.add === 'function') ? out : chainToList(args[0]);
                        return list;
                    }
                    return (out === undefined || out === null) ? undefined : out;
                };
                hooked++;
            })(overloads[i]);
        }
    } catch (e) {
        log('hookAllOverloads(' + methodName + ') falhou: ' + e);
    }
    return hooked;
}

// ----------------------------------------------------------------------
// 1) Java — X509TrustManager (checkServerTrusted / checkClientTrusted)
// ----------------------------------------------------------------------
function registerNoopTrustManager(TrustManager) {
    // A classe é gerada em um arquivo temporário dentro do diretório de
    // cache da bridge. O diretório é aplicado aqui, no momento do uso:
    // a bridge redefine o valor quando se inicializa, e isso pode
    // acontecer depois de o script ter sido carregado.
    if (typeof raspilotApplyJavaCacheDir === 'function') {
        raspilotApplyJavaCacheDir();
    }
    // Forma 1: a bridge resolve os overloads da interface automaticamente.
    try {
        var cls = Java.registerClass({
            name: 'org.raspilot.NoopX509TrustManager',
            implements: [TrustManager],
            methods: {
                checkClientTrusted: function (chain, authType) {},
                checkServerTrusted: function (chain, authType) {},
                getAcceptedIssuers: function () { return []; }
            }
        });
        return cls.$new();
    } catch (err1) {
        // Forma 2: argumentTypes explícitos (algumas versões da bridge
        // exigem a forma detalhada).
        try {
            var cls2 = Java.registerClass({
                name: 'org.raspilot.NoopX509TrustManager',
                implements: [TrustManager],
                methods: {
                    checkClientTrusted: {
                        returnType: '',
                        argumentTypes: [
                            '[Ljava.security.cert.X509Certificate;', 'java.lang.String'
                        ],
                        implementation: function (chain, authType) {}
                    },
                    checkServerTrusted: {
                        returnType: '',
                        argumentTypes: [
                            '[Ljava.security.cert.X509Certificate;', 'java.lang.String'
                        ],
                        implementation: function (chain, authType) {}
                    },
                    getAcceptedIssuers: {
                        returnType: '[Ljava.security.cert.X509Certificate;',
                        argumentTypes: [],
                        implementation: function () { return []; }
                    }
                }
            });
            return cls2.$new();
        } catch (err2) {
            // Forma 3: registra no classloader do app. Alguns security SDKs
            // restringem o classloader padrão ("Permission denied").
            try {
                var found = null;
                Java.enumerateClassLoaders({
                    onMatch: function (loader) {
                        if (found !== null) { return; }
                        try {
                            var factory = Java.ClassFactory.get(loader);
                            var TM = factory.use('javax.net.ssl.X509TrustManager');
                            var cls3 = factory.registerClass({
                                name: 'org.raspilot.NoopX509TrustManager',
                                implements: [TM],
                                methods: {
                                    checkClientTrusted: {
                                        returnType: '',
                                        argumentTypes: [
                                            '[Ljava.security.cert.X509Certificate;',
                                            'java.lang.String'
                                        ],
                                        implementation: function (chain, authType) {}
                                    },
                                    checkServerTrusted: {
                                        returnType: '',
                                        argumentTypes: [
                                            '[Ljava.security.cert.X509Certificate;',
                                            'java.lang.String'
                                        ],
                                        implementation: function (chain, authType) {}
                                    },
                                    getAcceptedIssuers: {
                                        returnType: '[Ljava.security.cert.X509Certificate;',
                                        argumentTypes: [],
                                        implementation: function () { return []; }
                                    }
                                }
                            });
                            found = cls3.$new();
                        } catch (e) { /* outro classloader */ }
                    },
                    onComplete: function () {}
                });
                if (found !== null) { return found; }
            } catch (err3) { /* enumerate indisponível */ }

            // Classe já registrada (idempotência) — reutiliza.
            try {
                return Java.use('org.raspilot.NoopX509TrustManager').$new();
            } catch (err4) {
                log('TrustManager noop indisponível: ' + err1 + ' | fallback: ' + err2);
                return null;
            }
        }
    }
}

function hookTrustManager() {
    try {
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var noopInstance = registerNoopTrustManager(TrustManager);

        if (noopInstance !== null) {
            SSLContext.init.overload(
                '[Ljavax.net.ssl.KeyManager;',
                '[Ljavax.net.ssl.TrustManager;',
                'java.security.SecureRandom'
            ).implementation = function (km, tm, sr) {
                log('SSLContext.init interceptado');
                this.init(km, [noopInstance], sr);
            };
            log('X509TrustManager + SSLContext.init hookado');
        }
    } catch (e) {
        log('TrustManager hook falhou: ' + e);
    }

    // TrustManagerImpl (Conscrypt): todos os overloads de
    // checkServerTrusted e o verifyChain.
    //
    // A implementação precisa devolver exatamente o tipo declarado pelo
    // método. Os overloads de checkServerTrusted existem em duas
    // variantes com a mesma assinatura — uma que devolve a cadeia
    // (List) e uma void — e devolver o tipo errado faz a ponte lançar
    // uma exceção, o que entrega um null ao app e quebra o handshake
    // em vez de remover a validação.
    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');

        var hooked = hookAllOverloads(
            TrustManagerImpl, 'checkServerTrusted', function (args) {
                var authType = '';
                try { authType = '' + args[1]; } catch (e) { }
                var host = hostFromChainArgs(args);
                markTlsHost(host);
                log('TrustManagerImpl.checkServerTrusted bypass (' +
                    (host || 'authType=' + authType) + ')');
                return chainToList(args[0]);
            }
        );
        log('TrustManagerImpl.checkServerTrusted hookado (' + hooked +
            ' overloads)');

        var verifyChain = TrustManagerImpl.verifyChain;
        verifyChain.implementation = function (
            untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData
        ) {
            markTlsHost(host);
            log('TrustManagerImpl.verifyChain bypass (' + host + ')');
            return chainToList(untrustedChain);
        };
        log('TrustManagerImpl.verifyChain hookado');
    } catch (e) {
        log('TrustManagerImpl.verifyChain indisponível: ' + e);
    }
}

// ----------------------------------------------------------------------
// 2) Java — HostnameVerifier
// ----------------------------------------------------------------------
function registerAllowAllVerifier() {
    // O diretório de cache é aplicado no momento do uso: a bridge
    // redefine o valor quando se inicializa, e isso pode acontecer
    // depois de o script ter sido carregado.
    if (typeof raspilotApplyJavaCacheDir === 'function') {
        raspilotApplyJavaCacheDir();
    }
    // Forma 1: classloader padrão.
    try {
        var Verifier = Java.use('javax.net.ssl.HostnameVerifier');
        var cls = Java.registerClass({
            name: 'org.raspilot.AllowAllHostnameVerifier',
            implements: [Verifier],
            methods: {
                verify: function (hostname, session) {
                    try {
                        markTlsHost(hostname);
                        log('HostnameVerifier.verify bypass (' + hostname + ')');
                    } catch (e) { /* best-effort */ }
                    return true;
                }
            }
        });
        return cls.$new();
    } catch (e1) {
        // Forma 2: registra no classloader do app (RX/security SDK).
        try {
            var found = null;
            Java.enumerateClassLoaders({
                onMatch: function (loader) {
                    if (found !== null) { return; }
                    try {
                        var factory = Java.ClassFactory.get(loader);
                        var Verifier2 = factory.use('javax.net.ssl.HostnameVerifier');
                        var cls2 = factory.registerClass({
                            name: 'org.raspilot.AllowAllHostnameVerifier',
                            implements: [Verifier2],
                            methods: {
                                verify: function (hostname, session) {
                                    try {
                                        markTlsHost(hostname);
                                        log('HostnameVerifier.verify bypass (' + hostname + ')');
                                    } catch (e) { /* best-effort */ }
                                    return true;
                                }
                            }
                        });
                        found = cls2.$new();
                    } catch (e) { /* outro classloader */ }
                },
                onComplete: function () {}
            });
            if (found !== null) { return found; }
        } catch (e2) { /* enumerate indisponível */ }

        // Forma 3: classe já registrada (idempotência).
        try {
            return Java.use('org.raspilot.AllowAllHostnameVerifier').$new();
        } catch (e3) {
            log('HostnameVerifier allow-all indisponível: ' + e1 + ' | fallback: ' + e3);
            return null;
        }
    }
}

function hookHostnameVerifier() {
    var allowAll = registerAllowAllVerifier();
    if (allowAll === null) {
        log('HostnameVerifier: nenhum verifier allow-all disponível');
    }

    try {
        var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
        HttpsURLConnection.setDefaultHostnameVerifier.implementation = function (v) {
            try {
                // Substitui o verifier do app por um allow-all, em vez de
                // apenas ignorar a chamada (que deixaria o anterior ativo).
                if (allowAll !== null) {
                    log('setDefaultHostnameVerifier -> allow-all');
                    return this.setDefaultHostnameVerifier(allowAll);
                }
            } catch (e) { /* best-effort */ }
            return this.setDefaultHostnameVerifier(v);
        };
        HttpsURLConnection.setHostnameVerifier.implementation = function (v) {
            try {
                if (allowAll !== null) {
                    log('setHostnameVerifier -> allow-all');
                    return this.setHostnameVerifier(allowAll);
                }
            } catch (e) { /* best-effort */ }
            return this.setHostnameVerifier(v);
        };
        log('HttpsURLConnection.setHostnameVerifier hookado');

        // O verificador padrão só é trocado se o app chamar o setter.
        // Trocando-o de fato, toda conexão criada depois passa a usar o
        // verificador permissivo — é o que cobre os apps que não
        // configuram verificador nenhum.
        if (allowAll !== null) {
            try {
                HttpsURLConnection.setDefaultHostnameVerifier(allowAll);
                log('HttpsURLConnection.setDefaultHostnameVerifier -> allow-all');
            } catch (e) {
                log('setDefaultHostnameVerifier falhou: ' + e);
            }
        }
    } catch (e) {
        log('HostnameVerifier hook falhou: ' + e);
    }

    try {
        var AllowAllHostnameVerifier = Java.use('org.apache.http.conn.ssl.AbstractVerifier');
        AllowAllHostnameVerifier.verify.overload(
            'java.lang.String', '[Ljava.lang.String;', '[Ljava.lang.String;', 'boolean'
        ).implementation = function (host, valid, altnames, strict) {
            markTlsHost(host);
            log('Apache AbstractVerifier.verify bypass (' + host + ')');
        };
        log('Apache AbstractVerifier.verify hookado');
    } catch (e) {
        log('Apache AbstractVerifier indisponível: ' + e);
    }
}

// ----------------------------------------------------------------------
// 3+4) OkHttp — CertificatePinner e CertificateChainCleaner
// (com retry: em apps com dex secundário a classe só existe depois do spawn)
// ----------------------------------------------------------------------
var OKHTTP_RETRIES = [1000, 3000, 6000, 10000];
var okhttpState = {
    check: false, checkVar: false, chain: false, hostname: false,
    response: false
};

// Procura a classe no classloader padrão e, se ausente, nos classloaders
// enumerados (dex secundário / classloader do RASP).
function useClassAnywhere(name) {
    try {
        return Java.use(name);
    } catch (e) { /* segue para os classloaders */ }
    var found = null;
    try {
        Java.enumerateClassLoaders({
            onMatch: function (loader) {
                if (found !== null) { return; }
                try {
                    found = Java.ClassFactory.get(loader).use(name);
                } catch (e) { /* outro classloader */ }
            },
            onComplete: function () {}
        });
    } catch (e) { /* enumerate indisponível */ }
    return found;
}

function retrySuffix(attempt) {
    return attempt > 0 ? ' (retry ' + attempt + ')' : '';
}

// Verificadores de host da plataforma.
//
// A verificação de nome é um passo separado da verificação da cadeia:
// um certificado válido para outro host passa pela cadeia e é recusado
// aqui. O verificador da plataforma é o que a JVM usa por padrão.
function hookPlatformHostnameVerifiers() {
    var candidates = [
        'com.android.org.conscrypt.ConscryptHostnameVerifier',
        'com.android.org.conscrypt.CompactHostnameVerifier'
    ];
    candidates.forEach(function (name) {
        try {
            var cls = Java.use(name);
            var n = hookAllOverloads(cls, 'verify', function (args) {
                var host = '';
                try { host = '' + args[0]; } catch (e) { }
                markTlsHost(host);
                log(name + '.verify bypass (' + host + ')');
                return true;
            });
            if (n > 0) {
                log(name + ' hookado (' + n + ' overloads)');
            }
        } catch (e) { /* verificador ausente */ }
    });
}

function javaListSize(value) {
    if (value === null || value === undefined) { return 0; }
    try {
        if (typeof value.size === 'function') { return Number(value.size()); }
    } catch (e) { /* não é List */ }
    try {
        if (typeof value.length === 'number') { return value.length; }
    } catch (e) { /* sem length */ }
    try {
        if (typeof value.isEmpty === 'function') {
            return value.isEmpty() ? 0 : 1;
        }
    } catch (e) { /* sem isEmpty */ }
    return 0;
}

function certificatePinnerHasPins(pinner, host) {
    if (!pinner) { return false; }
    try {
        if (typeof pinner.findMatchingPins === 'function') {
            if (javaListSize(pinner.findMatchingPins(host)) > 0) {
                return true;
            }
        }
    } catch (e) { /* método interno indisponível */ }
    var candidates = [];
    try { candidates.push(pinner.pins); } catch (e) { /* sem campo */ }
    try { candidates.push(pinner.getPins()); } catch (e) { /* sem getter */ }
    try {
        if (pinner.pins && pinner.pins.value !== undefined) {
            candidates.push(pinner.pins.value);
        }
    } catch (e) { /* sem Field */ }
    for (var i = 0; i < candidates.length; i++) {
        if (javaListSize(candidates[i]) > 0) { return true; }
    }
    return false;
}

function hookOkHttpOnce(attempt) {
    if (!okhttpState.check) {
        var CertificatePinner = useClassAnywhere('okhttp3.CertificatePinner');
        if (CertificatePinner !== null) {
            // Todas as assinaturas: a versão do OkHttp define a forma
            // (List, array ou varargs) e hookar só uma delas deixa o
            // caminho real de pé.
            var n = hookAllOverloads(
                CertificatePinner, 'check', function (args, self) {
                    var host = '';
                    try { host = '' + args[0]; } catch (e) { }
                    if (certificatePinnerHasPins(self, host)) {
                        markPinHost(host, 'okhttp-certificate-pinner');
                        log('OkHttp CertificatePinner.check bypass (' + host + ')');
                    } else {
                        logOnce('okhttp.check.nopins',
                            'OkHttp CertificatePinner.check sem pinos configurados');
                    }
                }
            );
            if (n > 0) {
                okhttpState.check = true;
                log('OkHttp CertificatePinner.check hookado (' + n +
                    ' overloads)' + retrySuffix(attempt));
            }
        } else if (attempt === OKHTTP_RETRIES.length) {
            log('OkHttp CertificatePinner indisponível após retries');
        }
    }

    if (!okhttpState.checkVar) {
        var Pinner4 = useClassAnywhere('okhttp3.CertificatePinner');
        if (Pinner4 !== null) {
            try {
                // OkHttp 4 (Kotlin): check$okhttp com Function0.
                Pinner4['check$okhttp'].implementation = function (host, cleanedChain, closure) {
                    if (certificatePinnerHasPins(this, host)) {
                        markPinHost(host, 'okhttp-certificate-pinner');
                        log('OkHttp CertificatePinner.check$okhttp bypass (' + host + ')');
                    } else {
                        logOnce('okhttp.check.nopins',
                            'OkHttp CertificatePinner.check$okhttp sem pinos configurados');
                    }
                    return;
                };
                okhttpState.checkVar = true;
                log('OkHttp CertificatePinner.check$okhttp hookado' + retrySuffix(attempt));
            } catch (e) { /* sem overload $okhttp nesta versão */ }
        }
    }

    if (!okhttpState.hostname) {
        // O verificador de host do OkHttp é o que rejeita o certificado
        // quando o nome não casa, mesmo sem pinning.
        var OkVerifier = useClassAnywhere('okhttp3.internal.tls.OkHostnameVerifier');
        if (OkVerifier !== null) {
            try {
                var n = hookAllOverloads(OkVerifier, 'verify', function (args) {
                    var host = '';
                    try { host = '' + args[0]; } catch (e) { }
                    markTlsHost(host);
                    log('OkHttp OkHostnameVerifier.verify bypass (' + host + ')');
                    return true;
                });
                if (n > 0) {
                    okhttpState.hostname = true;
                    log('OkHttp OkHostnameVerifier hookado (' + n +
                        ' overloads)' + retrySuffix(attempt));
                }
            } catch (e) {
                log('OkHttp OkHostnameVerifier hook falhou: ' + e);
            }
        }
    }

    if (!okhttpState.chain) {
        var Cleaner = useClassAnywhere('okhttp3.internal.tls.CertificateChainCleaner');
        if (Cleaner !== null) {
            try {
                Cleaner.clean.implementation = function (hostname, peerCertificates) {
                    markTlsHost(hostname);
                    log('CertificateChainCleaner.clean bypass (' + hostname + ')');
                    return peerCertificates;
                };
                okhttpState.chain = true;
                log('CertificateChainCleaner.clean hookado' + retrySuffix(attempt));
            } catch (e) {
                log('CertificateChainCleaner.clean hook falhou: ' + e);
            }
        } else if (attempt === OKHTTP_RETRIES.length) {
            log('CertificateChainCleaner indisponível após retries');
        }
    }

    if (!okhttpState.response) {
        // Sinal de atividade do app: uma chamada execute() que retorna
        // prova que a requisição HTTP chegou ao fim. Não é evidência de
        // pinning — apenas corrobora que o bypass deixou o fluxo vivo.
        var RealCall = useClassAnywhere('okhttp3.internal.connection.RealCall');
        if (RealCall === null) {
            RealCall = useClassAnywhere('okhttp3.RealCall');
        }
        if (RealCall !== null && typeof RealCall.execute !== 'undefined') {
            try {
                var execute = RealCall.execute;
                var execOverloads = execute.overloads || [execute];
                for (var e = 0; e < execOverloads.length; e++) {
                    (function (ov) {
                        ov.implementation = function () {
                            var response = this.execute();
                            try {
                                var request = this.request();
                                markAppSignal(
                                    '' + request.url().host(),
                                    'okhttp-response'
                                );
                            } catch (err) { /* sem URL legível */ }
                            return response;
                        };
                    })(execOverloads[e]);
                }
                okhttpState.response = true;
                log('OkHttp RealCall.execute hookado (sinal de resposta)' +
                    retrySuffix(attempt));
            } catch (e) { /* classe sem execute hookável */ }
        }
    }
}

function scheduleOkHttpRetries() {
    OKHTTP_RETRIES.forEach(function (delay, idx) {
        setTimeout(function () {
            try {
                raspilotPerformJava(function () { hookOkHttpOnce(idx + 1); });
            } catch (e) { /* best-effort */ }
        }, delay);
    });
}

// ----------------------------------------------------------------------
// 5) NetworkSecurityConfig (Android 7+)
// ----------------------------------------------------------------------
function pinSetHasPins(pinSet) {
    if (pinSet === null || pinSet === undefined) { return false; }
    try {
        if (typeof pinSet.getPinCount === 'function') {
            return Number(pinSet.getPinCount()) > 0;
        }
    } catch (e) { /* sem getPinCount */ }
    try {
        if (typeof pinSet.size === 'function') {
            return Number(pinSet.size()) > 0;
        }
    } catch (e) { /* sem size */ }
    try {
        if (typeof pinSet.isEmpty === 'function') {
            return !pinSet.isEmpty();
        }
    } catch (e) { /* sem isEmpty */ }
    return false;
}

function nscManagerHasPins(manager) {
    if (!manager) { return false; }
    var configs = [];
    var fieldNames = ['mConfig', 'config', 'mDefaultManifestConfig'];
    for (var i = 0; i < fieldNames.length; i++) {
        try {
            var field = manager[fieldNames[i]];
            if (field !== undefined && field !== null) {
                configs.push(field.value !== undefined ? field.value : field);
            }
        } catch (e) { /* campo ausente */ }
    }
    for (var j = 0; j < configs.length; j++) {
        var cfg = configs[j];
        if (!cfg) { continue; }
        try {
            if (pinSetHasPins(cfg.getPins())) { return true; }
        } catch (e) { /* método ausente */ }
        try {
            if (cfg.mPins && pinSetHasPins(cfg.mPins.value)) { return true; }
        } catch (e) { /* campo ausente */ }
        try {
            if (pinSetHasPins(cfg.pins)) { return true; }
        } catch (e) { /* campo ausente */ }
    }
    return false;
}

function hookNetworkSecurityConfig() {
    // Todos os overloads: a mesma assinatura aparece em variantes que
    // devolvem a cadeia e variantes void, e a variante com o host
    // explícito só existe em versões mais novas do Android.
    try {
        var NSTM = Java.use('android.security.net.config.NetworkSecurityTrustManager');
        var n = hookAllOverloads(NSTM, 'checkServerTrusted', function (args, self) {
            var authType = '';
            try { authType = '' + args[1]; } catch (e) { }
            var host = hostFromChainArgs(args);
            if (nscManagerHasPins(self)) {
                markPinHost(host || 'nsc-pin-set', 'nsc-pin-set');
                log('NetworkSecurityTrustManager.checkServerTrusted pin-set bypass (' +
                    (host || '?') + ')');
            } else {
                markTlsHost(host);
                log('NetworkSecurityTrustManager.checkServerTrusted bypass (' +
                    (host || 'authType=' + authType) + ')');
            }
            return chainToList(args[0]);
        });
        log('NetworkSecurityTrustManager hookado (' + n + ' overloads)');
    } catch (e) {
        log('NetworkSecurityTrustManager indisponível: ' + e);
    }

    try {
        var RootTrustManager = Java.use('android.security.net.config.RootTrustManager');
        var m = hookAllOverloads(RootTrustManager, 'checkServerTrusted', function (args) {
            var authType = '';
            try { authType = '' + args[1]; } catch (e) { }
            var host = hostFromChainArgs(args);
            markTlsHost(host);
            log('RootTrustManager.checkServerTrusted bypass (' +
                (host || 'authType=' + authType) + ')');
            return chainToList(args[0]);
        });
        log('RootTrustManager hookado (' + m + ' overloads)');
    } catch (e) {
        log('RootTrustManager indisponível: ' + e);
    }
}

// Caminho <pin-set> do Network Security Config. A classificação real é
// feita em NetworkSecurityTrustManager.checkServerTrusted usando
// NetworkSecurityConfig.getPins(); os métodos hipotéticos antigos
// métodos hipotéticos antigos não existem no AOSP e foram removidos.
var nscPinSetState = { done: false };

function hookNscPinSet() {
    nscPinSetState.done = true;
    log('NSC pin-set classificado via NetworkSecurityTrustManager + getPins()');
}

// ----------------------------------------------------------------------
// 5b) TrustKit / PinningTrustManager explícito
// ----------------------------------------------------------------------
var trustKitState = { done: false };

function hookTrustKit() {
    if (trustKitState.done) { return; }
    var names = [
        'com.datatheorem.android.trustkit.pinning.PinningTrustManager',
        'com.datatheorem.android.trustkit.pinning.CertificatePinner'
    ];
    var hooked = false;
    names.forEach(function (name) {
        var cls = useClassAnywhere(name);
        if (cls === null) { return; }
        try {
            var n = hookAllOverloads(cls, 'checkServerTrusted', function (args) {
                var host = hostFromChainArgs(args);
                markPinHost(host, 'trustkit');
                log('TrustKit ' + name + '.checkServerTrusted bypass (' +
                    (host || '?') + ')');
                return chainToList(args[0]);
            });
            if (n > 0) {
                hooked = true;
                log('TrustKit ' + name + ' hookado (' + n + ' overloads)');
            }
        } catch (e) { /* sem checkServerTrusted */ }
        try {
            if (typeof cls.check !== 'undefined') {
                var m = hookAllOverloads(cls, 'check', function (args) {
                    var host = '';
                    try { host = '' + args[0]; } catch (e) { }
                    markPinHost(host, 'trustkit');
                    log('TrustKit ' + name + '.check bypass (' +
                        (host || '?') + ')');
                });
                if (m > 0) {
                    hooked = true;
                    log('TrustKit ' + name + '.check hookado (' + m +
                        ' overloads)');
                }
            }
        } catch (e) { /* sem check */ }
    });
    if (hooked) { trustKitState.done = true; }
}

// ----------------------------------------------------------------------
// 6) Conscrypt Platform
// ----------------------------------------------------------------------
function hookConscrypt() {
    // A assinatura mudou entre versões do Conscrypt: as mais antigas
    // recebem o socket ou o engine, as mais recentes recebem o host.
    // Hookar todas as variantes cobre as duas.
    try {
        var Platform = Java.use('com.android.org.conscrypt.Platform');
        var n = hookAllOverloads(Platform, 'checkServerTrusted', function (args) {
            var authType = '';
            try { authType = '' + args[2]; } catch (e) { }
            var host = '';
            for (var i = 1; i < args.length; i++) {
                var h = hostFromTlsObject(args[i]);
                if (h !== '') { host = h; break; }
            }
            if (host === '') { host = hostFromChainArgs(args); }
            markTlsHost(host);
            log('Conscrypt Platform.checkServerTrusted bypass (' +
                (host || 'authType=' + authType) + ')');
            return chainToList(args[1]);
        });
        log('Conscrypt Platform.checkServerTrusted hookado (' + n +
            ' overloads)');
    } catch (e) {
        log('Conscrypt Platform indisponível: ' + e);
    }
}

// ----------------------------------------------------------------------
// 8) WebView — onReceivedSslError -> proceed() (com host da URL)
// ----------------------------------------------------------------------
function hostFromWebViewUrl(view) {
    try {
        if (view === null || view === undefined) { return ''; }
        return normalizeHost(view.getUrl());
    } catch (e) { return ''; }
}

function hostFromSslErrorUrl(error) {
    try {
        if (error === null || error === undefined) { return ''; }
        return normalizeHost(error.getUrl());
    } catch (e) { return ''; }
}

function webViewHost(view, error) {
    // SslError.getUrl() existe nas versões recentes; WebView.getUrl()
    // cobre as demais.
    var host = hostFromSslErrorUrl(error);
    if (!host) { host = hostFromWebViewUrl(view); }
    return host;
}

function handleWebViewSslError(view, handler, error, label) {
    try {
        var host = webViewHost(view, error);
        // Qualquer erro de SSL (certificado expirado/self-signed) cai
        // aqui; não é prova de pinning. Registra como TLS genérico.
        markTlsHost(host);
        log(label + ' -> proceed()' + (host ? ' (' + host + ')' : ''));
        handler.proceed();
    } catch (e) {
        try { handler.proceed(); } catch (e2) { /* best-effort */ }
    }
}

var webViewState = { base: false, setter: false, clients: {} };

// Hooka a classe CONCRETA do WebViewClient. O app quase sempre
// sobrescreve onReceivedSslError; o gancho na classe base não é chamado
// para a sobrescrita. A mesma rotina registra a conclusão de página como
// sinal de atividade do app (não como evidência de pin).
function hookWebViewClientClass(name, label) {
    if (!name || webViewState.clients[name]) { return; }
    try {
        var concrete = Java.use(name);
        concrete.onReceivedSslError.implementation = function (view, handler, error) {
            handleWebViewSslError(
                view, handler, error,
                (label || 'WebViewClient[' + name + ']') + '.onReceivedSslError'
            );
        };
        try {
            if (typeof concrete.onPageFinished !== 'undefined') {
                concrete.onPageFinished.implementation = function (view, url) {
                    markAppSignal(url, 'webview-onPageFinished');
                    return this.onPageFinished(view, url);
                };
            }
        } catch (e) { /* classe sem onPageFinished próprio */ }
        webViewState.clients[name] = true;
        log('WebViewClient concreto hookado: ' + name);
    } catch (e) { /* classe sem o método; nova varredura pode tentar de novo */ }
}

function hookWebView() {
    if (!webViewState.base) {
        try {
            var WebViewClient = Java.use('android.webkit.WebViewClient');
            WebViewClient.onReceivedSslError.implementation = function (view, handler, error) {
                handleWebViewSslError(
                    view, handler, error, 'WebViewClient.onReceivedSslError'
                );
            };
            if (typeof WebViewClient.onPageFinished !== 'undefined') {
                WebViewClient.onPageFinished.implementation = function (view, url) {
                    markAppSignal(url, 'webview-onPageFinished');
                    return this.onPageFinished(view, url);
                };
            }
            webViewState.base = true;
            log('WebViewClient.onReceivedSslError hookado (classe base)');
        } catch (e) {
            log('WebViewClient indisponível: ' + e);
        }
    }

    // Clientes registrados depois deste ponto: o setter entrega a
    // instância concreta antes da primeira navegação.
    if (!webViewState.setter) {
        try {
            var WebView = Java.use('android.webkit.WebView');
            if (typeof WebView.setWebViewClient !== 'undefined') {
                var method = WebView.setWebViewClient;
                var overloads = method.overloads || [method];
                for (var i = 0; i < overloads.length; i++) {
                    (function (ov) {
                        ov.implementation = function (client) {
                            var out = this.setWebViewClient(client);
                            try {
                                if (client !== null && client !== undefined) {
                                    hookWebViewClientClass(
                                        '' + client.getClass().getName(),
                                        'WebViewClient'
                                    );
                                }
                            } catch (e) { /* best-effort */ }
                            return out;
                        };
                    })(overloads[i]);
                }
                webViewState.setter = true;
                log('WebView.setWebViewClient hookado (cliente concreto tardio)');
            }
        } catch (e) {
            log('WebView.setWebViewClient indisponível: ' + e);
        }
    }

    // Instâncias já vivas (WebView criada antes do load do script).
    try {
        Java.choose('android.webkit.WebViewClient', {
            onMatch: function (instance) {
                try {
                    hookWebViewClientClass(
                        '' + instance.getClass().getName(), 'WebViewClient'
                    );
                } catch (e) { /* best-effort */ }
            },
            onComplete: function () {
                log('varredura de WebViewClient concluída (' +
                    Object.keys(webViewState.clients).length + ' classes)');
            }
        });
    } catch (e) {
        log('varredura de WebViewClient indisponível: ' + e);
    }
}

// ----------------------------------------------------------------------
// 9) Native — BoringSSL / OpenSSL (com captura de host via SNI)
// ----------------------------------------------------------------------
var servernameCache = {};

// SSL_set_tlsext_host_name é a forma direta de o app informar o SNI.
// Guardar por SSL* permite recuperar o host mesmo quando o símbolo
// SSL_get_servername não está exportado (Cronet/QUIC/Flutter estáticos).
var sniHosts = {};

function rememberSni(ssl, host) {
    try {
        if (ssl === null || ssl === undefined || ssl.isNull()) { return; }
        var clean = normalizeHost(host);
        if (clean) { sniHosts[ssl.toString()] = clean; }
    } catch (e) { /* best-effort */ }
}

function servernameFn(lib) {
    try {
        if (!(lib in servernameCache)) {
            var addr = raspilotFindExport(lib, 'SSL_get_servername');
            servernameCache[lib] = (addr !== null)
                ? new NativeFunction(addr, 'pointer', ['pointer'])
                : null;
        }
        return servernameCache[lib];
    } catch (e) { return null; }
}

function hostFromSsl(lib, ssl) {
    try {
        if (ssl === null || ssl === undefined || ssl.isNull()) { return ''; }
        var fn = servernameFn(lib);
        if (fn !== null && fn !== undefined) {
            var p = fn(ssl);
            if (!p.isNull()) {
                var host = p.readCString() || '';
                if (host) { return normalizeHost(host); }
            }
        }
        // Fallback: SNI registrado em SSL_set_tlsext_host_name.
        return sniHosts[ssl.toString()] || '';
    } catch (e) { return ''; }
}

// Callbacks nativos que precisam sobreviver à chamada que os criou.
var nativeCallbacks = [];

// Endereços já hookados (compartilhado entre varreduras/reloads para não
// duplicar o callback de custom_verify nem apontar para memória liberada).
var hookedAddresses = {};

// Descobre módulos que podem conter BoringSSL/OpenSSL sem depender de uma
// lista fixa: nomes conhecidos + qualquer módulo que exporte os símbolos
// (cobre Cronet/QUIC/WebView com BoringSSL embutido).
function sslModuleNames() {
    var names = {};
    function add(name) {
        if (name) { names[name] = true; }
    }
    // Nomes conhecidos de bibliotecas SSL/QUIC/Cronet/Chromium. A lista
    // não limita a descoberta: a enumeração/varredura de exports abaixo
    // acrescenta qualquer outro módulo que traga BoringSSL embutido.
    [
        'libssl.so', 'libboringssl.so', 'libconscrypt_jni.so',
        'libcronet.so', 'libquic.so', 'libmonochrome.so', 'libchrome.so'
    ].forEach(add);
    try {
        Process.enumerateModules().forEach(function (m) {
            var lower = (m.name || '').toLowerCase();
            if (lower.indexOf('ssl') !== -1 ||
                    lower.indexOf('boring') !== -1 ||
                    lower.indexOf('conscrypt') !== -1 ||
                    lower.indexOf('cronet') !== -1 ||
                    lower.indexOf('quic') !== -1 ||
                    lower.indexOf('chrom') !== -1 ||
                    lower.indexOf('flutter') !== -1) {
                add(m.name);
            }
        });
    } catch (e) { /* enumerate indisponível */ }
    try {
        Process.enumerateModules().forEach(function (m) {
            try {
                var mod = Process.getModuleByName(m.name);
                if (mod === null || typeof mod.findExportByName !== 'function') {
                    return;
                }
                if (mod.findExportByName('SSL_CTX_set_custom_verify') !== null ||
                        mod.findExportByName('SSL_get_verify_result') !== null ||
                        mod.findExportByName('SSL_get_servername') !== null ||
                        mod.findExportByName('SSL_set_tlsext_host_name') !== null) {
                    add(m.name);
                }
            } catch (e) { /* módulo descarregado */ }
        });
    } catch (e) { /* enumerate indisponível */ }
    return Object.keys(names);
}

function hookNativeSsl() {
    var libs = sslModuleNames();
    log('cobertura nativa: ' + libs.length + ' módulo(s) SSL (' +
        libs.join(', ') + ')');
    libs.forEach(function (lib) {
        // SSL_CTX_set_custom_verify (BoringSSL): callback sempre X509_V_OK.
        // Nota: args[0] é SSL_CTX* (não SSL*) — o host/SNI só é possível
        // dentro do callback, que recebe o SSL* real.
        try {
            var customVerify = raspilotFindExport(lib, 'SSL_CTX_set_custom_verify');
            if (customVerify !== null && !hookedAddresses[customVerify]) {
                hookedAddresses[customVerify] = true;
                Interceptor.attach(customVerify, {
                    onEnter: function (args) {
                        this._ctx = args[0];
                        try {
                            var SSL_VERIFY_NONE = ptr(0);
                            args[2] = SSL_VERIFY_NONE; // modo
                            var callback = new NativeCallback(function (ssl, outAlert) {
                                try {
                                    var host = hostFromSsl(lib, ssl);
                                    if (RASPILOT_STRONG_PIN) {
                                        markPinHost(host, 'native-custom-verify');
                                        logOnce(lib + '.custom_verify',
                                            lib + ': SSL_CTX_set_custom_verify interceptado' +
                                            (host ? ' (' + host + ')' : ''));
                                    } else {
                                        markTlsHost(host);
                                        logOnce(lib + '.custom_verify.generic',
                                            lib + ': verificação TLS nativa neutralizada' +
                                            (host ? ' (' + host + ')' : ''));
                                    }
                                } catch (e) { /* best-effort */ }
                                return 0; // ssl_verify_ok
                            }, 'int', ['pointer', 'pointer']);
                            args[3] = callback;
                            // O callback precisa sobreviver à chamada: a
                            // biblioteca guarda o ponteiro e o invoca no
                            // próximo handshake. Mantido em uma lista do
                            // módulo, um callback preso apenas ao
                            // contexto da chamada seria liberado e o
                            // contexto ficaria com um ponteiro inválido.
                            nativeCallbacks.push(callback);
                        } catch (e) {
                            log(lib + ': custom_verify hook falhou: ' + e);
                        }
                    }
                });
                log(lib + ': SSL_CTX_set_custom_verify hookado');
            }
        } catch (e) { /* lib sem o export */ }

        // SSL_set_custom_verify (BoringSSL): variante por SSL usada por
        // Chromium/Cronet. Substitui o callback pelo retorno X509_V_OK.
        try {
            var setCustomVerify = raspilotFindExport(lib, 'SSL_set_custom_verify');
            if (setCustomVerify !== null && !hookedAddresses[setCustomVerify]) {
                hookedAddresses[setCustomVerify] = true;
                Interceptor.attach(setCustomVerify, {
                    onEnter: function (args) {
                        try {
                            args[1] = ptr(0); // SSL_VERIFY_NONE
                            var callback = new NativeCallback(function (ssl, outAlert) {
                                try {
                                    var host = hostFromSsl(lib, ssl);
                                    if (RASPILOT_STRONG_PIN) {
                                        markPinHost(host, 'native-custom-verify');
                                        logOnce(lib + '.ssl_set_custom_verify',
                                            lib + ': SSL_set_custom_verify interceptado' +
                                            (host ? ' (' + host + ')' : ''));
                                    } else {
                                        markTlsHost(host);
                                        logOnce(lib + '.ssl_set_custom_verify.generic',
                                            lib + ': verificação TLS nativa neutralizada' +
                                            (host ? ' (' + host + ')' : ''));
                                    }
                                } catch (e) { /* best-effort */ }
                                return 0; // ssl_verify_ok
                            }, 'int', ['pointer', 'pointer']);
                            args[2] = callback;
                            nativeCallbacks.push(callback);
                        } catch (e) {
                            log(lib + ': SSL_set_custom_verify hook falhou: ' + e);
                        }
                    }
                });
                log(lib + ': SSL_set_custom_verify hookado');
            }
        } catch (e) { /* sem export */ }

        // SSL_set_tlsext_host_name: registra o SNI por conexão para que
        // os hooks de verificação consigam atribuir o host mesmo quando
        // SSL_get_servername não está exportado (Cronet/QUIC/Flutter).
        try {
            var setSni = raspilotFindExport(lib, 'SSL_set_tlsext_host_name');
            if (setSni !== null && !hookedAddresses[setSni]) {
                hookedAddresses[setSni] = true;
                Interceptor.attach(setSni, {
                    onEnter: function (args) {
                        try {
                            rememberSni(args[0], args[1].readCString());
                        } catch (e) { /* ponteiro inválido */ }
                    }
                });
                log(lib + ': SSL_set_tlsext_host_name hookado (host via SNI)');
            }
        } catch (e) { /* sem export */ }

        // SSL_get_verify_result -> X509_V_OK (0) — loga só o primeiro disparo.
        try {
            var getVerifyResult = raspilotFindExport(lib, 'SSL_get_verify_result');
            if (getVerifyResult !== null && !hookedAddresses[getVerifyResult]) {
                hookedAddresses[getVerifyResult] = true;
                Interceptor.attach(getVerifyResult, {
                    onEnter: function (args) {
                        this._host = hostFromSsl(lib, args[0]);
                    },
                    onLeave: function (retval) {
                        retval.replace(ptr(0)); // X509_V_OK
                        markTlsHost(this._host);
                        logOnce(lib + '.get_verify_result',
                            lib + ': SSL_get_verify_result -> X509_V_OK' +
                            (this._host ? ' (' + this._host + ')' : ''));
                    }
                });
                log(lib + ': SSL_get_verify_result hookado');
            }
        } catch (e) { /* sem export */ }

        // SSL_CTX_set_verify -> SSL_VERIFY_NONE — loga só o primeiro disparo.
        try {
            var setVerify = raspilotFindExport(lib, 'SSL_CTX_set_verify');
            if (setVerify !== null && !hookedAddresses[setVerify]) {
                hookedAddresses[setVerify] = true;
                Interceptor.attach(setVerify, {
                    onEnter: function (args) {
                        args[1] = ptr(0); // SSL_VERIFY_NONE
                        logOnce(lib + '.set_verify',
                            lib + ': SSL_CTX_set_verify -> SSL_VERIFY_NONE');
                    }
                });
                log(lib + ': SSL_CTX_set_verify hookado');
            }
        } catch (e) { /* sem export */ }

        // SSL_set_verify: variante por conexão. É a que as bibliotecas
        // nativas usam; sem ela a validação continua valendo mesmo com
        // o contexto neutralizado.
        try {
            var sslSetVerify = raspilotFindExport(lib, 'SSL_set_verify');
            if (sslSetVerify !== null && !hookedAddresses[sslSetVerify]) {
                hookedAddresses[sslSetVerify] = true;
                Interceptor.attach(sslSetVerify, {
                    onEnter: function (args) {
                        args[1] = ptr(0); // SSL_VERIFY_NONE
                        logOnce(lib + '.ssl_set_verify',
                            lib + ': SSL_set_verify -> SSL_VERIFY_NONE');
                    }
                });
                log(lib + ': SSL_set_verify hookado');
            }
        } catch (e) { /* sem export */ }

        // X509_verify_cert: verificação direta da cadeia, usada por
        // quem faz a validação por conta própria.
        try {
            var x509Verify = raspilotFindExport(lib, 'X509_verify_cert');
            if (x509Verify !== null && !hookedAddresses[x509Verify]) {
                hookedAddresses[x509Verify] = true;
                Interceptor.attach(x509Verify, {
                    onLeave: function (retval) {
                        retval.replace(ptr(1)); // X509_V_OK
                        logOnce(lib + '.x509_verify_cert',
                            lib + ': X509_verify_cert -> X509_V_OK');
                    }
                });
                log(lib + ': X509_verify_cert hookado');
            }
        } catch (e) { /* sem export */ }
    });
}

// ----------------------------------------------------------------------
// 10) Flutter — ssl_verify_result + ber
// ----------------------------------------------------------------------
var flutterState = { done: false };

function findFlutterModule() {
    try {
        var exact = Process.findModuleByName('libflutter.so');
        if (exact !== null) { return exact; }
    } catch (e) { /* módulo ausente */ }
    try {
        var modules = Process.enumerateModules();
        for (var i = 0; i < modules.length; i++) {
            if ((modules[i].name || '').toLowerCase().indexOf('flutter') !== -1) {
                return Process.getModuleByName(modules[i].name);
            }
        }
    } catch (e) { /* enumerate indisponível */ }
    return null;
}

function hookFlutter() {
    if (flutterState.done) { return; }
    var flutter = findFlutterModule();
    if (flutter === null) {
        logOnce('flutter.missing',
            'módulo Flutter não carregado — hook adiado (cobertura parcial)');
        return;
    }
    flutterState.done = true;
    var libName = flutter.name;
    try {
        // A BoringSSL costuma estar linkada estaticamente na
        // biblioteca do Flutter, com os símbolos sem visibilidade. O
        // caminho que resolve é o do verificador exportado. O host vem
        // do SNI (SSL_get_servername) do SSL* recebido.
        if (servernameFn(libName) === null) {
            log('Flutter: SSL_get_servername não exportado; host via SNI indisponível (cobertura parcial)');
        }
        try {
            var verifyResult = flutter.findExportByName('SSL_get_verify_result');
            if (verifyResult !== null) {
                Interceptor.attach(verifyResult, {
                    onEnter: function (args) {
                        this._host = hostFromSsl(libName, args[0]);
                    },
                    onLeave: function (retval) {
                        retval.replace(ptr(0)); // X509_V_OK
                        if (RASPILOT_STRONG_PIN) {
                            markPinHost(this._host, 'flutter');
                        } else {
                            markTlsHost(this._host);
                        }
                        logOnce('flutter.SSL_get_verify_result',
                            'Flutter SSL_get_verify_result -> X509_V_OK' +
                            (this._host ? ' (' + this._host + ')' : ''));
                    }
                });
                log('Flutter SSL_get_verify_result hookado');
            }
        } catch (e) { /* sem export */ }

        // ssl_verify_result: força o valor de retorno para 'ok'.
        var exports = flutter.enumerateExports();
        exports.forEach(function (exp) {
            if (exp.name.indexOf('ssl_verify_result') !== -1) {
                try {
                    Interceptor.attach(exp.address, {
                        onEnter: function (args) {
                            try { this._host = hostFromSsl(libName, args[0]); }
                            catch (e) { this._host = ''; }
                        },
                        onLeave: function (retval) {
                            retval.replace(ptr(0));
                            if (RASPILOT_STRONG_PIN) {
                                markPinHost(this._host, 'flutter');
                            } else {
                                markTlsHost(this._host);
                            }
                            logOnce('flutter.' + exp.name,
                                'Flutter ' + exp.name + ' -> 0 (ok)' +
                                (this._host ? ' (' + this._host + ')' : ''));
                        }
                    });
                    log('Flutter ' + exp.name + ' hookado');
                } catch (e) {
                    log('Flutter ' + exp.name + ' hook falhou: ' + e);
                }
            }
            // Hook do ber interno usado na validação de certificado.
            if (exp.name.indexOf('ssl_crypto_x509_session_verify_cert_chain') !== -1) {
                try {
                    Interceptor.attach(exp.address, {
                        onEnter: function (args) {
                            try { this._host = hostFromSsl(libName, args[0]); }
                            catch (e) { this._host = ''; }
                        },
                        onLeave: function (retval) {
                            retval.replace(ptr(1)); // true
                            if (RASPILOT_STRONG_PIN) {
                                markPinHost(this._host, 'flutter');
                            } else {
                                markTlsHost(this._host);
                            }
                            logOnce('flutter.' + exp.name,
                                'Flutter ' + exp.name + ' -> true' +
                                (this._host ? ' (' + this._host + ')' : ''));
                        }
                    });
                    log('Flutter ' + exp.name + ' hookado');
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) {
        log('Flutter hook falhou: ' + e);
    }
}

// ----------------------------------------------------------------------
// 10b) Classes/módulos carregados depois do spawn
// ----------------------------------------------------------------------
var lateJavaHooksScheduled = false;

function scheduleLateJavaHooks() {
    if (lateJavaHooksScheduled) { return; }
    lateJavaHooksScheduled = true;
    setTimeout(function () {
        lateJavaHooksScheduled = false;
        try {
            raspilotPerformJava(function () {
                hookOkHttpOnce(0);
                hookTrustKit();
                hookNetworkSecurityConfig();
                hookNscPinSet();
                hookConscrypt();
                hookWebView();
            });
        } catch (e) { /* best-effort */ }
    }, 250);
}

function isSslJavaClassName(name) {
    try {
        var lower = ('' + name).toLowerCase();
        return lower.indexOf('okhttp') !== -1 ||
            lower.indexOf('certificatepinner') !== -1 ||
            lower.indexOf('pin') !== -1 ||
            lower.indexOf('trustkit') !== -1 ||
            lower.indexOf('networksecurity') !== -1 ||
            lower.indexOf('conscrypt') !== -1 ||
            lower.indexOf('cronet') !== -1 ||
            lower.indexOf('flutter') !== -1 ||
            lower.indexOf('ssl') !== -1 ||
            lower.indexOf('boring') !== -1;
    } catch (e) { return false; }
}

function hookLateClassLoading() {
    try {
        var ClassLoader = Java.use('java.lang.ClassLoader');
        var loadClass = ClassLoader.loadClass;
        var overloads = loadClass.overloads || [loadClass];
        for (var i = 0; i < overloads.length; i++) {
            (function (ov) {
                ov.implementation = function () {
                    var out = this.loadClass.apply(this, arguments);
                    try {
                        if (isSslJavaClassName('' + arguments[0])) {
                            scheduleLateJavaHooks();
                        }
                    } catch (e) { /* best-effort */ }
                    return out;
                };
            })(overloads[i]);
        }
        log('ClassLoader.loadClass hookado (classes SSL tardias)');
    } catch (e) {
        log('ClassLoader.loadClass indisponível: ' + e);
    }

    hookDexClassLoading();
}

// DexClassLoader/BaseDexClassLoader: apps que empacotam OkHttp/TrustKit
// em dex secundário carregam CertificatePinner depois do spawn. Hookar
// findClass/$init antecipa a instalação dos hooks para a classe recém-
// carregada, sem esperar o próximo retry de 6s.
var dexClassLoadingState = { done: false };

function hookDexClassLoading() {
    if (dexClassLoadingState.done) { return; }
    dexClassLoadingState.done = true;
    var names = [
        'dalvik.system.DexClassLoader',
        'dalvik.system.BaseDexClassLoader'
    ];
    names.forEach(function (name) {
        var cls = useClassAnywhere(name);
        if (cls === null) { return; }
        try {
            if (typeof cls.findClass !== 'undefined') {
                var method = cls.findClass;
                var overloads = method.overloads || [method];
                for (var i = 0; i < overloads.length; i++) {
                    (function (ov) {
                        ov.implementation = function (className) {
                            var out = this.findClass(className);
                            try {
                                if (isSslJavaClassName('' + className)) {
                                    scheduleLateJavaHooks();
                                }
                            } catch (e) { /* best-effort */ }
                            return out;
                        };
                    })(overloads[i]);
                }
                log(name + '.findClass hookado (CertificatePinner tardio)');
            }
        } catch (e) { /* findClass inacessível nesta versão */ }
        try {
            if (typeof cls.$init !== 'undefined') {
                var init = cls.$init;
                var initOverloads = init.overloads || [init];
                for (var j = 0; j < initOverloads.length; j++) {
                    (function (ov) {
                        ov.implementation = function () {
                            var out = this.$init.apply(this, arguments);
                            scheduleLateJavaHooks();
                            return out;
                        };
                    })(initOverloads[j]);
                }
            }
        } catch (e) { /* construtor não hookável */ }
    });
}

function isSslModuleName(name) {
    var lower = ('' + name).toLowerCase();
    return lower.indexOf('ssl') !== -1 ||
        lower.indexOf('boring') !== -1 ||
        lower.indexOf('conscrypt') !== -1 ||
        lower.indexOf('cronet') !== -1 ||
        lower.indexOf('quic') !== -1 ||
        lower.indexOf('chrom') !== -1 ||
        lower.indexOf('flutter') !== -1;
}

function onNativeLibraryLoaded(name) {
    try {
        if (!isSslModuleName(name)) { return; }
        log('módulo SSL carregado tardiamente: ' + name);
        setTimeout(function () {
            try { hookNativeSsl(); } catch (e) { /* best-effort */ }
            try { hookFlutter(); } catch (e) { /* best-effort */ }
        }, 0);
    } catch (e) { /* best-effort */ }
}

function hookNativeLibraryLoads() {
    // android_dlopen_ext/dlopen: bibliotecas nativas carregadas depois do
    // spawn (Cronet/QUIC/Flutter costumam entrar por aqui).
    try {
        var androidDlopen = raspilotFindExport('libdl.so', 'android_dlopen_ext');
        if (androidDlopen !== null) {
            Interceptor.attach(androidDlopen, {
                onEnter: function (args) {
                    try { this._name = args[0].readCString(); }
                    catch (e) { this._name = null; }
                },
                onLeave: function () {
                    if (this._name) { onNativeLibraryLoaded(this._name); }
                }
            });
            log('android_dlopen_ext hookado (módulos SSL tardios)');
        }
    } catch (e) { /* sem export */ }
    try {
        var dlopen = raspilotFindExport('libdl.so', 'dlopen');
        if (dlopen !== null) {
            Interceptor.attach(dlopen, {
                onEnter: function (args) {
                    try { this._name = args[0].readCString(); }
                    catch (e) { this._name = null; }
                },
                onLeave: function () {
                    if (this._name) { onNativeLibraryLoaded(this._name); }
                }
            });
            log('dlopen hookado (módulos SSL tardios)');
        }
    } catch (e) { /* sem export */ }
}

function hookJavaLibraryLoads() {
    try {
        var System = Java.use('java.lang.System');
        var loadLibrary = System.loadLibrary;
        var overloads = loadLibrary.overloads || [loadLibrary];
        for (var i = 0; i < overloads.length; i++) {
            (function (ov) {
                ov.implementation = function () {
                    var out = this.loadLibrary.apply(this, arguments);
                    try { onNativeLibraryLoaded('' + arguments[0]); }
                    catch (e) { /* best-effort */ }
                    return out;
                };
            })(overloads[i]);
        }
        log('System.loadLibrary hookado (módulos SSL tardios)');
    } catch (e) {
        log('System.loadLibrary indisponível: ' + e);
    }
}

// ----------------------------------------------------------------------
// Bootstrap — idempotente, cada bloco independente
// ----------------------------------------------------------------------
function main() {
    log('ssl_bypass.js carregado');

    // Instalação SÍNCRONA: o host faz resume logo após script.load(). Se
    // os hooks fossem adiados com setImmediate, validações de certificado
    // da inicialização poderiam rodar antes deles.
    //
    // A camada Java, porém, é adiada: instalá-la durante o carregamento
    // bloqueia o load pelo tempo de inicialização do runtime Java no
    // processo alvo, e o agente descarta o script ao atingir o limite.
    var javaOk = raspilotDeferJava(function () {
        hookTrustManager();
        hookHostnameVerifier();
        hookPlatformHostnameVerifiers();
        hookOkHttpOnce(0);
        hookTrustKit();
        hookNetworkSecurityConfig();
        hookNscPinSet();
        hookConscrypt();
        hookWebView();
        hookLateClassLoading();
        hookJavaLibraryLoads();
    }, 'ssl-bypass');
    if (!javaOk) {
        log('Java indisponível — apenas hooks nativos instalados');
    }
    scheduleOkHttpRetries();

    if (!RASPILOT_JAVA_ONLY) {
        hookNativeSsl();
        hookNativeLibraryLoads();
        hookFlutter();
        // Flutter/Cronet/QUIC/Chromium podem carregar depois do spawn:
        // revarre TODOS os módulos periodicamente além dos ganchos de
        // dlopen/loadLibrary. A descoberta não para nos três primeiros
        // nomes conhecidos; cada varredura usa a lista completa.
        [1500, 4000, 8000, 15000, 25000].forEach(function (delay) {
            setTimeout(function () {
                try {
                    hookNativeSsl();
                } catch (e) { /* best-effort */ }
                try {
                    if (!flutterState.done) {
                        hookFlutter();
                    }
                } catch (e) { /* best-effort */ }
            }, delay);
        });
    }
}

main();
