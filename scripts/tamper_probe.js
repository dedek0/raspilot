/*
 * RASPilot — Sonda de anti-tampering em memória.
 *
 * Simula uma assinatura de pacote alterada sem reinstalar o APK, mas
 * somente quando o app realmente pede assinaturas:
 * - getPackageInfo/getInstalledPackages com GET_SIGNATURES ou
 *   GET_SIGNING_CERTIFICATES devolvem uma Signature[] diferente;
 * - checkSignatures devolve SIGNATURE_MISMATCH (-3).
 *
 * Chamadas genéricas como getPackageInfo(pkg, 0) continuam intocadas e
 * não geram evidência. O protocolo é explícito:
 *   hook-installed:<n>   — hooks de assinatura instalados;
 *   signature-read:<api> — o app leu assinaturas de fato.
 * A fase só é considerada exercitada quando ambos aparecem.
 *
 * Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
 */

'use strict';

var MODE = '__RASPILOT_TAMPER_MODE__';
var TARGET = '__RASPILOT_PACKAGE_NAME__';

var GET_SIGNATURES = 0x00000040;
var GET_SIGNING_CERTIFICATES = 0x08000000;
var SIGNATURE_MISMATCH = -3;

var SIGNATURE_METHODS = [
    'getPackageInfo',
    'getPackageInfoAsUser',
    'getPackageArchiveInfo',
    'getInstalledPackages',
    'getInstalledApplications'
];

function report(msg) {
    try {
        send({ type: 'tamper-probe', message: msg });
    } catch (e) { /* host indisponível */ }
}

function text(value) {
    try {
        if (value === null || value === undefined) {
            return '';
        }
        if (value.value !== undefined && value.value !== null) {
            return String(value.value);
        }
        return String(value);
    } catch (e) {
        return '';
    }
}

function isTarget(pkg) {
    if (!TARGET) {
        return true;
    }
    return pkg === TARGET;
}

function flagValue(value) {
    if (value === null || value === undefined) {
        return -1;
    }
    if (typeof value === 'number') {
        return value;
    }
    try {
        if (typeof value.getValue === 'function') {
            return value.getValue();
        }
    } catch (e) { /* não é PackageInfoFlags */ }
    return -1;
}

function requestsSignatures(args) {
    for (var i = 0; i < args.length; i++) {
        var flags = flagValue(args[i]);
        if (flags < 0) {
            continue;
        }
        if ((flags & GET_SIGNATURES) !== 0 ||
                (flags & GET_SIGNING_CERTIFICATES) !== 0) {
            return true;
        }
    }
    return false;
}

function hasSignatures(info) {
    try {
        return info !== null && info.signatures !== null &&
            info.signatures.value !== null &&
            info.signatures.value.length > 0;
    } catch (e) {
        return false;
    }
}

function fakeSignature() {
    var Signature = Java.use('android.content.pm.Signature');
    var bytes = Java.array(
        'byte', [0x52, 0x41, 0x53, 0x50, 0x69, 0x6c, 0x6f, 0x74]
    );
    return Signature.$new(bytes);
}

function replaceInfo(info, api) {
    var applied = false;
    try {
        var fake = Java.array(
            'android.content.pm.Signature', [fakeSignature()]
        );
        info.signatures.value = fake;
        var current = info.signatures.value;
        if (current !== null && current !== undefined && current.length > 0) {
            applied = true;
        }
    } catch (e) {
        report('falha ao alterar assinaturas: ' + e);
    }
    // A API pública de SigningInfo não tem construtor a partir de
    // Signature[]; anular evita expor o certificado original ao lado da
    // assinatura sintética.
    try {
        info.signingInfo.value = null;
    } catch (e) { /* campo ausente antes da API 28 */ }
    if (applied) {
        report('tamper-applied:' + api);
        report('signature-read:' + api);
    } else {
        report('falha ao confirmar alteracao de assinaturas: ' + api);
    }
    return applied;
}

function handleInfo(info, api, signatureFlags) {
    if (info === null || info === undefined) {
        return false;
    }
    var pkg = text(info.packageName);
    if (!isTarget(pkg)) {
        return false;
    }
    if (!signatureFlags && !hasSignatures(info)) {
        return false;
    }
    return replaceInfo(info, api);
}

function handleList(list, api, signatureFlags) {
    var changed = false;
    if (list === null || list === undefined) {
        return false;
    }
    try {
        var size = list.size();
        for (var i = 0; i < size; i++) {
            var item = list.get(i);
            if (handleInfo(item, api, signatureFlags)) {
                changed = true;
            }
        }
    } catch (e) {
        report('falha ao percorrer ' + api + ': ' + e);
    }
    return changed;
}

function handleApplicationList(list, api) {
    if (list === null || list === undefined) {
        return;
    }
    try {
        var size = list.size();
        for (var i = 0; i < size; i++) {
            var item = list.get(i);
            var pkg = text(item.packageName);
            // ApplicationInfo não carrega assinaturas: nada é alterado
            // nem conta como sonda exercitada.
        }
    } catch (e) {
        report('falha ao percorrer ' + api + ': ' + e);
    }
}

function hookMethod(PM, name, count) {
    if (typeof PM[name] === 'undefined') {
        return count;
    }
    try {
        PM[name].overloads.forEach(function (overload) {
            try {
                overload.implementation = function () {
                    var args = Array.prototype.slice.call(arguments);
                    var signatureFlags = requestsSignatures(args);
                    var result = overload.apply(this, args);
                    try {
                        if (name === 'getInstalledPackages') {
                            handleList(result, name, signatureFlags);
                        } else if (name === 'getInstalledApplications') {
                            // ApplicationInfo não carrega assinaturas: com
                            // flags de assinatura, registra a leitura sem
                            // tentar neutralizar.
                            if (signatureFlags) {
                                handleApplicationList(result, name);
                            }
                        } else {
                            handleInfo(result, name, signatureFlags);
                        }
                    } catch (e) {
                        report('falha ao tratar ' + name + ': ' + e);
                    }
                    return result;
                };
                count++;
            } catch (e) { /* overload incompatível */ }
        });
    } catch (e) { /* método ausente nesta API */ }
    return count;
}

function hookSignatureApis() {
    var count = 0;
    try {
        var PM = Java.use('android.app.ApplicationPackageManager');
        SIGNATURE_METHODS.forEach(function (name) {
            count = hookMethod(PM, name, count);
        });
    } catch (e) {
        report('falha ao hookar APIs de assinatura: ' + e);
    }
    return count;
}

function hookCheckSignatures() {
    var count = 0;
    try {
        var PM = Java.use('android.app.ApplicationPackageManager');
        if (typeof PM.checkSignatures === 'undefined') {
            return 0;
        }
        PM.checkSignatures.overloads.forEach(function (overload) {
            try {
                overload.implementation = function () {
                    var args = Array.prototype.slice.call(arguments);
                    var pkg1 = text(args[0]);
                    var pkg2 = text(args[1]);
                    if (!isTarget(pkg1) && !isTarget(pkg2)) {
                        return overload.apply(this, args);
                    }
                    report('tamper-applied:checkSignatures');
                    report('signature-read:checkSignatures');
                    return SIGNATURE_MISMATCH;
                };
                count++;
            } catch (e) { /* overload incompatível */ }
        });
    } catch (e) {
        report('falha ao hookar checkSignatures: ' + e);
    }
    return count;
}

function install() {
    report('instalando hooks de assinatura em memória');
    var count = hookSignatureApis() + hookCheckSignatures();
    report('hook-installed:' + count);
}

function main() {
    if (MODE !== 'tamper') {
        report('sham: bridge Java ativa, hooks de assinatura desligados');
        return;
    }
    report('tamper_probe.js carregado');
    if (typeof raspilotDeferJava === 'function') {
        if (!raspilotDeferJava(install, 'tamper-probe')) {
            report('Java indisponível — sonda de tamper não instalada');
        }
        return;
    }
    if (!raspilotPerformJava(install)) {
        report('Java indisponível — sonda de tamper não instalada');
    }
}

main();
