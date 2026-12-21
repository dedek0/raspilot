"""RASPilot — Verificação Anti-Hooking.

Audita se o app alvo possui proteção contra frameworks de hooking
(Xposed, LSPosed, EdXposed, Cydia Substrate e hooks inline como
SandHook, YAHFA, LSPlant, Whale e Dobby) e se essa proteção resiste a
um bypass real. O veredito ``protection_detected`` indica se o app
implementa checagens anti-hook; ``bypass_successful`` indica se o
``scripts/anti_hooking_bypass.js`` conseguiu neutralizá-las.

Fluxo (todos os vetores são independentes e consolidados em ``run_all``):

1. Vetores de dispositivo: pacotes de frameworks instalados, módulos em
   ``/data/adb`` (LSPosed/Riru) e libs de hook mapeadas no processo.
2. Detecção estática: assinaturas de frameworks anti-hook no APK.
3. Observação dinâmica: spawn com script que registra (sem bloquear) as
   checagens anti-hook executadas pelo app em runtime.
4. Bypass: novo spawn com ``scripts/anti_hooking_bypass.js`` que
   neutraliza as checagens observadas; o sucesso exige evidência real
   (e o app permanecendo vivo — morte durante o bypass significa que o
   RASP reagiu por outro vetor).
5. Sondas ativas via módulo: confirmação de instalação dos hooks no
   processo e verificação de visibilidade de ``/proc/self/maps``, para
   exercitar o bypass mesmo quando o app não consulta APIs de framework
   na janela.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import logging
import os
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from checks.apk_utils import pull_apk, scan_apk
from checks.static import app_owned_targets, merge_signature_detection, vector_view
from checks.stealth import PROC_FILTER_SCRIPT, load_stealth, unload_stealth
from device_manager import frida_port_replacements
from rasp_vendors import VENDORS
from logcat_analyzer import (
    analyze_logcat,
    analyze_since,
    classify_failure,
    format_detection_signals,
    format_evidence,
    get_logcat_mark,
)
from script_loader import (
    enumerate_module_names,
    load_script,
    load_script_file,
    safe_detach,
    safe_unload,
)
from instrumentation import ModuleConfig, XposedManager

if TYPE_CHECKING:  # evita import circular em tempo de importação
    from device_manager import DeviceManager

logger = logging.getLogger("raspilot.checks.anti_hooking")

# Intervalo entre as consultas feitas durante a janela de observacao.
# Exposto como constante para que os testes nao dependam de esperar
# tempo real.
OBSERVATION_POLL_INTERVAL = 1.0


# Caminho do script de bypass relativo à raiz do projeto.
HOOK_BYPASS_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "anti_hooking_bypass.js"
)

# Script de rastreio de morte do processo (quem chama exit/kill e com
# que pilha) — observado junto com o script anti-hook.
KILL_TRACE_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "kill_trace.js"
)

# Substrings que identificam frameworks de hooking nos packages instalados.
HOOK_PACKAGE_KEYWORDS = (
    "xposed",
    "lsposed",
    "riru",
    "substrate",
    "lspd",
    "taichi",
    "tai_chi",
    "lspatch",
    "edxp",
)

# Substrings que identificam libs/módulos de frameworks de hooking.
# Frida/gadget ficam de fora de propósito: a detecção deles é papel do
# anti_frida e, nesta auditoria, o próprio RASPilot injeta o Frida.
HOOK_MODULE_KEYWORDS = (
    "xposed",
    "lsposed",
    "lspd",
    "edxposed",
    "edxp",
    "substrate",
    "sandhook",
    "yahfa",
    "lsplant",
    "whale",
    "dobby",
    "andhook",
    "riru",
    "epic",
    "xhook",
    "bytehook",
    "shadowhook",
    # Zygote-injection: módulos Zygisk são injeção no zygote por
    # definição (ex: zygisk_lsposed, zygisk_vector — o framework
    # "Vector" usado como módulo Zygisk).
    "zygisk",
    "shamiko",
    "lspatch",
    "taichi",
    "pine",
)

# Assinaturas estáticas no APK: (tipo, [(needle_bytes, descrição), ...]).
# Ordem define a prioridade de evidências dentro de cada tipo.
STATIC_SIGNATURES: List[Tuple[str, List[Tuple[bytes, str]]]] = [
    ("xposed", [
        (b"de.robv.android.xposed", "pacote Xposed clássico"),
        (b"XposedBridge", "classe XposedBridge"),
        (b"IXposedHookLoadPackage", "interface IXposedHookLoadPackage"),
        (b"XC_MethodHook", "classe XC_MethodHook"),
        (b"XposedHelpers", "classe XposedHelpers"),
    ]),
    ("lsposed", [
        (b"org.lsposed", "pacote LSPosed"),
        (b"LSPosed", "string LSPosed"),
        (b"lspd", "serviço lspd do LSPosed"),
        (b"LSPlant", "framework de hook LSPlant"),
        (b"liblsplant", "lib lsplant"),
    ]),
    ("edxposed", [
        (b"edxposed", "string EdXposed"),
        (b"elderdrivers", "pacote elderdrivers (EdXposed)"),
        (b"edxp", "string edxp"),
    ]),
    ("substrate", [
        (b"com.saurik.substrate", "Cydia Substrate"),
        (b"libsubstrate", "lib do Substrate"),
        (b"Substrate", "string Substrate"),
    ]),
    ("inline_hook", [
        (b"SandHook", "framework SandHook"),
        (b"YAHFA", "framework YAHFA"),
        (b"libwhale", "framework Whale"),
        (b"libdobby", "framework Dobby"),
        (b"me.weishu.epic", "framework Epic"),
        (b"AndHook", "framework AndHook"),
        (b"shadowhook", "framework ShadowHook"),
        (b"libxhook", "framework xHook"),
        (b"libbytehook", "framework ByteHook"),
    ]),
    ("frida", [
        (b"re.frida.server", "path do frida-server embutido"),
        (b"gum-js-loop", "thread GumJS citada no código"),
        (b"libfrida", "referência a libfrida"),
        (b"linjector", "linjector do Frida"),
        (b"frida", "string 'frida' (anti-Frida embutido)"),
    ]),
]

# Assinaturas dos SDKs de RASP conhecidos, derivadas do catálogo.
# O nome do pacote é a assinatura mais estável de um SDK.
_VENDOR_SIGNATURES: List[Tuple[bytes, str]] = []
for _vendor in VENDORS:
    for _token in _vendor.tokens:
        if "." not in _token:
            continue
        _needle = _token.encode("utf-8")
        if any(existing[0] == _needle for existing in _VENDOR_SIGNATURES):
            continue
        _VENDOR_SIGNATURES.append((_needle, f"SDK de RASP {_vendor.name}"))

if _VENDOR_SIGNATURES:
    STATIC_SIGNATURES.append(("rasp_sdk", _VENDOR_SIGNATURES))

# Prioridade do tipo principal quando há várias assinaturas no APK.
STATIC_PRIORITY = ["xposed", "lsposed", "edxposed", "substrate", "inline_hook", "frida"]

# Métodos de observação considerados sinais FRACOS: leitura de
# /proc/.../maps, /proc/.../status, /proc/net/tcp (port-scan) e
# .../comm (nomes de threads) também tem uso legítimo (profiling,
# crash handlers, rede), então sozinhos não comprovam proteção anti-hook.
WEAK_DETECTION_METHODS = (
    "maps_scan",
    "status_scan",
    "net_scan",
    "comm_scan",
    "native_dl_iterate_phdr",
    "tmp_dir_scan",
    "dir_scan",
)

# Categorias de logcat que são evidência DESTE vetor. TLS (pinning),
# debug (anti-debug), root e emulador são reações de outros vetores e
# não podem, sozinhas, sustentar um veredito anti-hook.
HOOK_LOG_CATEGORIES = ("hooking",)

# Espera após o teardown para capturar kills assíncronos de RASP.
POST_WINDOW_RECHECK_SECONDS = 4.0

# Tentativa da fase Java "boot" (Class.forName/File/Runtime/ClassLoader)
# antes do resume, com timeout curto. Falha aqui não interrompe: a fase
# Java pós-resume continua sendo o fallback.
PRE_RESUME_JAVA_TIMEOUT = 3.0


def _logcat_hook_signals(logcat: dict, limit: int = 4) -> List[str]:
    """Sinais de logcat específicos do vetor anti-hooking."""
    if not isinstance(logcat, dict):
        return []
    return format_detection_signals(logcat, HOOK_LOG_CATEGORIES, limit=limit)


def _is_actual_kill(message: str) -> bool:
    """Só um kill com chamada/pilha é evidência de auto-destruição."""
    text = str(message or "")
    return "<-" in text or "backtrace" in text.lower()


def _contains_token(text: str, term: str, ignore: Optional[str] = None) -> bool:
    """Casa ``term`` como token, removendo o package do próprio alvo.

    Espelha a regra dos scripts JS: "fridaplayer"/"com.example.frida"
    não são evidência de framework, mas "de.robv.android.xposed" é.
    """
    if not term:
        return False
    lowered = str(text or "").lower()
    if ignore:
        lowered = lowered.replace(str(ignore).lower(), "")
    start = 0
    while True:
        idx = lowered.find(term.lower(), start)
        if idx == -1:
            return False
        before = lowered[idx - 1] if idx > 0 else ""
        after = (
            lowered[idx + len(term)]
            if idx + len(term) < len(lowered)
            else ""
        )
        if not (before.isalnum() or after.isalnum()):
            return True
        start = idx + 1

# Trechos de log do anti_hooking_bypass.js que comprovam que uma checagem
# anti-hook foi neutralizada em runtime (diferente de mero "hook instalado").
# Tipo de mensagem que carrega evidência real de bypass: a checagem do
# app foi exercitada e o resultado foi neutralizado. O simples "hook
# instalado" é diagnóstico e não sustenta o veredito.
BYPASS_EVIDENCE_TYPE = "bypass-evidence"
BYPASS_EVIDENCE_MARKERS = ("neutralizado", "bloqueado", "removido")

# Script de OBSERVAÇÃO (não bypass): registra as checagens anti-hook que o
# app executa (Class.forName de classes Xposed, File.exists em paths de
# frameworks, Runtime.exec com 'frida', buscas nativas strstr/strcmp por
# strings de frameworks, abertura de /proc/self/maps e stack traces com
# frames Xposed) e as envia ao host via send().
HOOK_DETECTION_SCRIPT = """
'use strict';

// true = apenas hooks Java (após o resume); false = apenas nativos
// (antes do resume, sem bridge Java, rápido).
var RASPILOT_JAVA_ONLY = (typeof __RASPILOT_JAVA_ONLY__ !== 'undefined')
    ? __RASPILOT_JAVA_ONLY__
    : false;

// Palavras-chave de frameworks de hooking que apps anti-hook procuram
// (em classes, paths, comandos e buscas nativas).
//
// Frida e seus artefatos (frida, libfrida, gum-js, linjector, gadget)
// pertencem ao vetor anti-Frida. Mantê-los aqui fazia a detecção de
// Frida aparecer como detecção anti-hook.
//
// Termos ambíguos ('whale', 'gadget') só casam quando aparecem como
// TOKEN isolado: "gadgets" ou "bluewhale" não são evidência de nada.
var HOOK_KEYWORDS = [
    'xposed', 'lsposed', 'lspd', 'edxposed', 'substrate',
    'sandhook', 'yahfa', 'lsplant', 'whale', 'dobby', 'riru', 'zygisk',
    'andhook', 'shadowhook', 'bytehook', 'xhook', 'lspatch', 'taichi',
    'pine'
];

// Nome do app auditado: um path do próprio pacote que contém o termo
// não é detecção de framework.
var RASPILOT_PACKAGE_NAME = (typeof __RASPILOT_PACKAGE_NAME__ !== 'undefined')
    ? ('' + __RASPILOT_PACKAGE_NAME__).toLowerCase()
    : '';

function withoutTargetPackage(lower) {
    var pkg = RASPILOT_PACKAGE_NAME;
    if (!pkg) { return lower; }
    var out = lower;
    var idx = out.indexOf(pkg);
    while (idx !== -1) {
        out = out.substring(0, idx) + out.substring(idx + pkg.length);
        idx = out.indexOf(pkg);
    }
    return out;
}

// Casa um termo como TOKEN, e não como substring solta.
//
// A comparação por substring transformava qualquer acesso do app a um
// arquivo próprio em "detecção" quando o nome do pacote continha o
// termo. A fronteira exige que o termo esteja isolado por caracteres
// não alfanuméricos.
function isTokenBoundary(ch) {
    return ch === '' || !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'));
}

function containsToken(lower, term) {
    var idx = lower.indexOf(term);
    while (idx !== -1) {
        var before = idx === 0 ? '' : lower.charAt(idx - 1);
        var after = lower.charAt(idx + term.length);
        if (isTokenBoundary(before) && isTokenBoundary(after)) { return true; }
        idx = lower.indexOf(term, idx + 1);
    }
    return false;
}

function matchesHookFramework(str) {
    try {
        if (str === null || str === undefined) { return false; }
        var lower = withoutTargetPackage(('' + str).toLowerCase());
        for (var i = 0; i < HOOK_KEYWORDS.length; i++) {
            if (containsToken(lower, HOOK_KEYWORDS[i])) { return true; }
        }
    } catch (e) { /* best-effort */ }
    return false;
}

// Um byte é fronteira de token quando não é alfanumérico.
function isTokenByte(c) {
    if (c === 0) { return true; }
    var lower = (c >= 65 && c <= 90) ? (c + 32) : c;
    return !((lower >= 97 && lower <= 122) || (lower >= 48 && lower <= 57));
}

// Procura os tokens de framework direto nos bytes do buffer, sem
// materializar a string: em função muito chamada, montar a string
// caractere a caractere é o que trava o app.
function bytesContainHook(buffer) {
    if (buffer === null || buffer === undefined) { return false; }
    var bytes = new Uint8Array(buffer);
    var lower = [];
    for (var i = 0; i < bytes.length; i++) {
        var c = bytes[i];
        lower[i] = (c >= 65 && c <= 90) ? (c + 32) : c;
    }
    for (var k = 0; k < HOOK_KEYWORDS.length; k++) {
        var needle = HOOK_KEYWORDS[k];
        var limit = lower.length - needle.length;
        for (var p = 0; p <= limit; p++) {
            var match = true;
            for (var j = 0; j < needle.length; j++) {
                if (lower[p + j] !== needle.charCodeAt(j)) { match = false; break; }
            }
            if (!match) { continue; }
            var before = p === 0 ? 0 : lower[p - 1];
            var after = (p + needle.length < lower.length) ? lower[p + needle.length] : 0;
            if (isTokenByte(before) && isTokenByte(after)) { return true; }
        }
    }
    return false;
}

// ----------------------------------------------------------------------
// Native — sondas de /proc, leituras posicionais, fds e diretórios
// ----------------------------------------------------------------------
//
// Técnicas que não deixam string de framework no binário: comparação de
// caminhos de leitura de /proc, enumeração de fds/map_files, leitura
// posicional (pread/FileChannel), dl_iterate_phdr x maps, regiões RWX e
// listagem de /data/adb/modules, /data/adb/lspd e /data/local/tmp.
var HOOK_MAPS_FDS = {};
var HOOK_STATUS_FDS = {};
var HOOK_MAPS_FPS = {};
var HOOK_STATUS_FPS = {};
var HOOK_DIR_FDS = {};
var HOOK_MAPS_STREAM = { seen: false, marker: false };
var HOOK_MAPS_POSITIONAL = { seen: false, marker: false };
var HOOK_MAPS_READ_SEEN = false;
var HOOK_DUAL_REPORTED = false;
var HOOK_MAPS_CONTENT_REPORTED = false;
var HOOK_REPORTED = {};

function reportHookOnce(key, method, detail) {
    if (HOOK_REPORTED[key]) { return; }
    HOOK_REPORTED[key] = true;
    report(method, detail);
}

function isOwnProcPath(path, suffix) {
    try {
        var p = '' + path;
        if (p === '/proc/self/' + suffix) { return true; }
        return p === '/proc/' + Process.id + '/' + suffix;
    } catch (e) { return false; }
}

function procPathKind(path) {
    try {
        var p = '' + path;
        while (p.length > 1 && p.charAt(p.length - 1) === '/') {
            p = p.substring(0, p.length - 1);
        }
        if (isOwnProcPath(p, 'maps')) { return 'maps'; }
        if (isOwnProcPath(p, 'status')) { return 'status'; }
        var fdDirs = [
            '/proc/self/fd', '/proc/self/map_files',
            '/proc/' + Process.id + '/fd', '/proc/' + Process.id + '/map_files'
        ];
        for (var i = 0; i < fdDirs.length; i++) {
            if (p === fdDirs[i] || p.indexOf(fdDirs[i] + '/') === 0) {
                return 'fdscan';
            }
        }
        if (p === '/data/adb/modules' || p === '/data/adb/lspd') {
            return 'module_dir';
        }
        if (p === '/data/local/tmp') { return 'tmp_dir'; }
    } catch (e) { /* best-effort */ }
    return null;
}

function trackProcFd(path, fd) {
    try {
        if (fd < 0) { return; }
        var kind = procPathKind(path);
        if (kind === 'maps') { HOOK_MAPS_FDS[fd] = true; }
        else if (kind === 'status') { HOOK_STATUS_FDS[fd] = true; }
        else if (kind === 'module_dir' || kind === 'tmp_dir') { HOOK_DIR_FDS[fd] = kind; }
        else if (kind === 'fdscan') {
            reportHookOnce('fd-open:' + path, 'fd_scan', 'abriu ' + path);
        }
    } catch (e) { /* best-effort */ }
}

function trackProcFp(path, fp) {
    try {
        if (path === null || path === undefined) { return; }
        var kind = procPathKind(path);
        var key = '' + fp;
        if (kind === 'maps') { HOOK_MAPS_FPS[key] = true; }
        else if (kind === 'status') { HOOK_STATUS_FPS[key] = true; }
        else if (kind === 'module_dir' || kind === 'tmp_dir') {
            reportHookOnce('dir-fopen:' + path, 'dir_scan', 'abriu ' + path);
        }
    } catch (e) { /* best-effort */ }
}

function bufferHasHookSample(buffer, size) {
    try {
        if (buffer === null || buffer === undefined || size <= 0) { return false; }
        return bytesContainHook(buffer.readByteArray(Math.min(size, 8192)));
    } catch (e) { return false; }
}

function hasRwxAnonymousRegion(text) {
    try {
        var lines = ('' + text).split('\\n');
        for (var i = 0; i < lines.length; i++) {
            var parts = lines[i].split(/\\s+/);
            if (parts.length < 2 || parts[1].indexOf('x') === -1) { continue; }
            var path = parts.length >= 6 ? parts.slice(5).join(' ') : '';
            if (path === '' || path.charAt(0) === '[') { return true; }
        }
    } catch (e) { /* best-effort */ }
    return false;
}

function recordMapsSample(channel, buffer, size) {
    var state = channel === 'stream' ? HOOK_MAPS_STREAM : HOOK_MAPS_POSITIONAL;
    var marker = bufferHasHookSample(buffer, size);
    state.seen = true;
    state.marker = state.marker || marker;
    HOOK_MAPS_READ_SEEN = true;

    if (marker && !HOOK_MAPS_CONTENT_REPORTED) {
        HOOK_MAPS_CONTENT_REPORTED = true;
        var text = '';
        try { text = buffer.readUtf8String(Math.min(size, 8192)) || ''; }
        catch (e) { text = ''; }
        report('native_maps_content', 'conteúdo de /proc/self/maps cita framework de hook');
        if (hasRwxAnonymousRegion(text)) {
            report('native_rwx_anonymous_map',
                'região executável anônima/RWX vista junto de framework no maps');
        }
    }

    if (!HOOK_DUAL_REPORTED && HOOK_MAPS_STREAM.seen && HOOK_MAPS_POSITIONAL.seen &&
            HOOK_MAPS_STREAM.marker !== HOOK_MAPS_POSITIONAL.marker) {
        HOOK_DUAL_REPORTED = true;
        report('native_dual_read_maps',
            'read/fgets=' + (HOOK_MAPS_STREAM.marker ? 'com framework' : 'sem framework') +
            ' e pread/FileChannel=' +
            (HOOK_MAPS_POSITIONAL.marker ? 'com framework' : 'sem framework') +
            ' divergem (filtro em apenas um caminho)');
    }
}

function recordStatusSample(channel, buffer, size) {
    try {
        if (buffer === null || buffer === undefined || size <= 0) { return; }
        var text = buffer.readUtf8String(Math.min(size, 4096)) || '';
        if (/TracerPid:\\s*[1-9][0-9]*/.test(text)) {
            // status_scan é fraco por definição no anti-hook (uso legítimo
            // de status existe), mas o caminho posicional também conta.
            report('status_scan', '/proc/self/status via ' + channel);
        }
    } catch (e) { /* best-effort */ }
}

function noteReadlink(path, buffer, size) {
    try {
        var target = '';
        if (size > 0 && buffer !== null && buffer !== undefined) {
            target = buffer.readUtf8String(size) || '';
        }
        if (procPathKind(path) === 'fdscan') {
            reportHookOnce('readlink:' + path, 'fd_scan',
                path + (target ? ' -> ' + target : ''));
        }
        if (target && matchesHookFramework(target)) {
            reportHookOnce('readlink-target:' + target, 'fd_artifact', target);
        }
    } catch (e) { /* best-effort */ }
}

function noteSensitiveDirFd(fd) {
    try {
        var kind = HOOK_DIR_FDS[fd];
        if (kind === undefined) { return; }
        reportHookOnce('getdents:' + kind, 'dir_scan',
            'getdents64 em ' + (kind === 'module_dir'
                ? '/data/adb/modules ou /data/adb/lspd'
                : '/data/local/tmp'));
    } catch (e) { /* best-effort */ }
}

// /proc/<pid>/maps, /proc/<pid>/status, /proc/net/tcp (port-scan das
// portas Frida) e .../comm (nomes de threads). Retorna o nome do método
// fraco ou null.
function procProbe(path) {
    try {
        var p = '' + path;
        if (p.indexOf('/proc/') !== 0) { return null; }
        if (p.indexOf('maps') !== -1) { return 'maps_scan'; }
        if (p.indexOf('status') !== -1) { return 'status_scan'; }
        if (p.indexOf('/net/tcp') !== -1) { return 'net_scan'; }
        if (p.indexOf('/comm') !== -1) { return 'comm_scan'; }
        var fdDirs = [
            '/proc/self/fd', '/proc/self/map_files',
            '/proc/' + Process.id + '/fd', '/proc/' + Process.id + '/map_files'
        ];
        for (var i = 0; i < fdDirs.length; i++) {
            if (p === fdDirs[i] || p.indexOf(fdDirs[i] + '/') === 0) {
                return 'fd_scan';
            }
        }
    } catch (e) { /* best-effort */ }
    return null;
}

// Diretórios de instalação de hooking/root. Paths exatos: um arquivo
// comum dentro de /data/local/tmp não vira "detecção".
function artifactDirProbe(path) {
    try {
        var p = '' + path;
        while (p.length > 1 && p.charAt(p.length - 1) === '/') {
            p = p.substring(0, p.length - 1);
        }
        if (p === '/data/adb/modules' || p === '/data/adb/lspd') {
            return 'module_dir_scan';
        }
        if (p === '/data/local/tmp') { return 'tmp_dir_scan'; }
    } catch (e) { /* best-effort */ }
    return null;
}

function report(method, detail) {
    send({ type: 'hook-detection', method: method, detail: detail });
}

// Falha de instalação de um hook de observação (diagnóstico — não conta
// como detecção pelo app).
function reportHookError(msg) {
    send({ type: 'hook-detection-error', message: msg });
}

function observePath(api, path) {
    var probe = procProbe(path);
    if (probe !== null) { report(probe, path + ' via ' + api); return; }
    var dirProbe = artifactDirProbe(path);
    if (dirProbe !== null) { report(dirProbe, path + ' via ' + api); return; }
    if (matchesHookFramework(path)) { report('native_' + api, path); }
}

// ----------------------------------------------------------------------
// Native — buscas por strings de frameworks (sem terminador garantido)
// ----------------------------------------------------------------------
if (!RASPILOT_JAVA_ONLY) {
// Limita o texto reportado: caminhos e comandos do app podem ser
// longos, e a trilha precisa continuar legível.
function shortText(value) {
    var text = '' + value;
    return text.length > 120 ? text.substring(0, 119) + '…' : text;
}

// A atribuição do chamador evita o falso positivo clássico: o motor do
// próprio agente compara strings internas dezenas de milhares de vezes
// por segundo, e sem filtrar a origem o runtime da ferramenta virava
// "app executou checagem anti-hook" (ver raspilotCallerIsAppCode).
['strstr', 'strcmp', 'strcasestr'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    var a = args[0].readCString();
                    var b = args[1].readCString();
                    if (name === 'strstr' || name === 'strcasestr') {
                        // (haystack, needle): o termo procurado é o
                        // segundo argumento. Reportar o haystack como
                        // "needle" tornava a evidência enganosa.
                        if (matchesHookFramework(b) && raspilotCallerIsAppCode(this)) {
                            report('native_' + name, 'needle=' + shortText(b));
                        }
                    } else if (matchesHookFramework(a) || matchesHookFramework(b)) {
                        if (raspilotCallerIsAppCode(this)) {
                            // strcmp compara dois lados; o lado que casa é o
                            // termo procurado pelo app.
                            var hit = matchesHookFramework(a) ? a : b;
                            report('native_' + name, 'needle=' + shortText(hit));
                        }
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

// memcmp — varre o buffer pelas mesmas strings (comparações por tamanho,
// típicas de checagens anti-hook sem string literal no binário).
//
// A busca é feita sobre os bytes: montar a string caractere a caractere
// trava o app em função muito chamada, e é o que o gancho de memcmp
// precisa evitar.
try {
    var memcmpAddr = raspilotFindExport('libc.so', 'memcmp');
    if (memcmpAddr !== null) {
        Interceptor.attach(memcmpAddr, {
            onEnter: function (args) {
                try {
                    var n = args[2].toInt32();
                    if (n > 0 && n <= 64) {
                        if (bytesContainHook(args[0].readByteArray(n)) ||
                                bytesContainHook(args[1].readByteArray(n))) {
                            // Buffers com string de framework podem ser
                            // do próprio motor do agente: só conta a
                            // comparação que partiu de código do app.
                            if (raspilotCallerIsAppCode(this)) {
                                report('native_memcmp', 'buffer contém string de framework');
                            }
                        }
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de hook nativo falhou: ' + e); }

// ----------------------------------------------------------------------
// Native — abertura/sondagem de paths (frameworks e /proc)
// ----------------------------------------------------------------------
['open', 'openat', 'openat64'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._path = '';
                try {
                    var pathPtr = (name === 'open') ? args[0] : args[1];
                    this._path = pathPtr.readCString();
                    observePath(name, this._path);
                } catch (e) { /* best-effort */ }
            },
            onLeave: function (retval) {
                try { trackProcFd(this._path, retval.toInt32()); }
                catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

['fopen', 'fopen64'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._path = '';
                try {
                    this._path = args[0].readCString();
                    observePath(name, this._path);
                } catch (e) { /* best-effort */ }
            },
            onLeave: function (retval) {
                try {
                    if (!retval.isNull()) { trackProcFp(this._path, retval); }
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

['access', 'stat', 'stat64', 'lstat', 'faccessat', 'faccessat2'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        var pathIndex = (name === 'faccessat' || name === 'faccessat2') ? 1 : 0;
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try { observePath(name, args[pathIndex].readCString()); }
                catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

// Leitura de maps/status por fluxo (read/fgets) e posicional
// (pread/pread64/FileChannel). Sem rastrear os dois caminhos, um filtro
// que hooka apenas um deles passa despercebido.
try {
    var readAddr = raspilotFindExport('libc.so', 'read');
    if (readAddr !== null) {
        Interceptor.attach(readAddr, {
            onEnter: function (args) {
                this._fd = args[0].toInt32();
                this._buf = args[1];
                this._maps = HOOK_MAPS_FDS[this._fd] === true;
                this._status = HOOK_STATUS_FDS[this._fd] === true;
            },
            onLeave: function (retval) {
                var n = retval.toInt32();
                if (n <= 0) { return; }
                try {
                    if (this._maps) { recordMapsSample('stream', this._buf, n); }
                    else if (this._status) { recordStatusSample('stream', this._buf, n); }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de read falhou: ' + e); }

['pread', 'pread64'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._fd = args[0].toInt32();
                this._buf = args[1];
                this._maps = HOOK_MAPS_FDS[this._fd] === true;
                this._status = HOOK_STATUS_FDS[this._fd] === true;
            },
            onLeave: function (retval) {
                var n = retval.toInt32();
                if (n <= 0) { return; }
                try {
                    if (this._maps) { recordMapsSample('positional', this._buf, n); }
                    else if (this._status) { recordStatusSample('positional', this._buf, n); }
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

try {
    var fgetsAddr = raspilotFindExport('libc.so', 'fgets');
    if (fgetsAddr !== null) {
        Interceptor.attach(fgetsAddr, {
            onEnter: function (args) {
                this._buf = args[0];
                var key = '' + args[2];
                this._maps = HOOK_MAPS_FPS[key] === true;
                this._status = HOOK_STATUS_FPS[key] === true;
            },
            onLeave: function (retval) {
                if (retval.isNull()) { return; }
                try {
                    if (this._maps) {
                        var line = this._buf.readCString() || '';
                        recordMapsSample('stream', this._buf, line.length);
                    } else if (this._status) {
                        var st = this._buf.readCString() || '';
                        recordStatusSample('stream', this._buf, st.length);
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de fgets falhou: ' + e); }

try {
    var getdentsAddr = raspilotFindExport('libc.so', 'getdents64');
    if (getdentsAddr !== null) {
        Interceptor.attach(getdentsAddr, {
            onEnter: function (args) { this._fd = args[0].toInt32(); },
            onLeave: function (retval) {
                if (retval.toInt32() > 0) { noteSensitiveDirFd(this._fd); }
            }
        });
    }
} catch (e) { reportHookError('instalação de getdents64 falhou: ' + e); }

try {
    var opendirAddr = raspilotFindExport('libc.so', 'opendir');
    if (opendirAddr !== null) {
        Interceptor.attach(opendirAddr, {
            onEnter: function (args) {
                try { observePath('opendir', args[0].readCString()); }
                catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de opendir falhou: ' + e); }

['readlink', 'readlinkat'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        var pathIndex = (name === 'readlinkat') ? 1 : 0;
        var bufIndex = (name === 'readlinkat') ? 2 : 1;
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._path = '';
                this._buf = args[bufIndex];
                try { this._path = args[pathIndex].readCString(); }
                catch (e) { /* best-effort */ }
            },
            onLeave: function (retval) {
                try { noteReadlink(this._path, this._buf, retval.toInt32()); }
                catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

// dl_iterate_phdr x maps: par clássico de cross-check de módulos.
try {
    var dlAddr = raspilotFindExport('libc.so', 'dl_iterate_phdr');
    if (dlAddr === null) {
        dlAddr = raspilotFindExport('libdl.so', 'dl_iterate_phdr');
    }
    if (dlAddr !== null) {
        Interceptor.attach(dlAddr, {
            onEnter: function (args) {
                try {
                    if (HOOK_MAPS_READ_SEEN) {
                        reportHookOnce('dl-crosscheck',
                            'native_dl_iterate_phdr_maps_crosscheck',
                            'dl_iterate_phdr após leitura de /proc/self/maps');
                    } else {
                        reportHookOnce('dl-only', 'native_dl_iterate_phdr',
                            'dl_iterate_phdr sem leitura de maps observada');
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de dl_iterate_phdr falhou: ' + e); }

}

// ----------------------------------------------------------------------
// Java — checagens anti-hook clássicas
// ----------------------------------------------------------------------
function reportStackHit(source, frames) {
    try {
        if (frames === null || frames === undefined) { return; }
        for (var i = 0; i < frames.length; i++) {
            var className = '' + frames[i].getClassName();
            if (matchesHookFramework(className)) {
                report(source, 'frame=' + className);
                return;
            }
        }
    } catch (e) { /* best-effort */ }
}

function installJavaHooks() {
    // Class.forName('de.robv.android.xposed.XposedBridge') — checagem
    // clássica de detecção de Xposed/LSPosed (dispara sem precisar achar).
    //
    // Só a sobrecarga de três argumentos é hookada. A de um argumento
    // NÃO pode ser substituída: ART resolve o nome usando o class
    // loader de quem chamou, e essa informação se perde quando o
    // original é invocado através do Frida — o ART passa a inferir o
    // caller a partir do frame do próprio agente e resolve a classe no
    // boot class loader. O efeito é pior que não hookar: o app passa a
    // receber ClassNotFoundException para classes legítimas, e apps que
    // carregam código de um class loader próprio (packers, plugins)
    // quebram na inicialização.
    //
    // A sobrecarga de três argumentos preserva a semântica: o loader
    // chega explícito, e a de um argumento delega para ela — a checagem
    // continua sendo interceptada.
    try {
        var ClassCl = Java.use('java.lang.Class');
        var forName3 = ClassCl.forName.overload(
            'java.lang.String', 'boolean', 'java.lang.ClassLoader'
        );
        forName3.implementation = function (name, initialize, loader) {
            try {
                if (matchesHookFramework(name)) { report('Class.forName', '' + name); }
            } catch (e) { /* best-effort */ }
            return forName3.call(this, name, initialize, loader);
        };
    } catch (e) { /* sobrecarga indisponível */ }

    // ClassLoader.loadClass — variante da mesma checagem.
    try {
        var ClassLoader = Java.use('java.lang.ClassLoader');
        ClassLoader.loadClass.overload('java.lang.String').implementation = function (name) {
            try {
                if (matchesHookFramework(name)) { report('ClassLoader.loadClass', '' + name); }
            } catch (e) { /* best-effort */ }
            return this.loadClass(name);
        };
    } catch (e) { /* Java indisponível */ }

    // Guarda a implementação anterior: no mesmo processo a camada
    // anti-Frida também observa File.exists/Runtime.exec e a segunda
    // instalação sobrescreveria a primeira.
    function previousImplementation(target) {
        try {
            return target.implementation || null;
        } catch (e) {
            return null;
        }
    }

    // File.exists — sondagem de paths de frameworks e de /proc.
    try {
        var File = Java.use('java.io.File');
        var prevExists = previousImplementation(File.exists);
        File.exists.implementation = function () {
            var path = '' + this.getAbsolutePath();
            try {
                var probe = procProbe(path);
                if (probe !== null) { report(probe, path + ' via File.exists'); }
                else {
                    var dirProbe = artifactDirProbe(path);
                    if (dirProbe !== null) { report(dirProbe, path + ' via File.exists'); }
                    else if (matchesHookFramework(path)) { report('File.exists', path); }
                }
            } catch (e) { /* best-effort */ }
            if (prevExists) { return prevExists.call(this); }
            return this.exists();
        };
    } catch (e) { /* Java indisponível */ }

    // File.list/listFiles e Os.listdir — enumeração de artefatos.
    try {
        var FileList = Java.use('java.io.File');
        var prevList = previousImplementation(FileList.list.overload());
        FileList.list.overload().implementation = function () {
            var out = prevList ? prevList.call(this) : this.list();
            try {
                var path = '' + this.getAbsolutePath();
                var dirProbe = artifactDirProbe(path);
                if (dirProbe !== null) { report(dirProbe, path + ' via File.list'); }
                if (out !== null && out !== undefined) {
                    for (var i = 0; i < out.length; i++) {
                        if (matchesHookFramework('' + out[i])) {
                            report('File.list_marker', path + '/' + out[i]);
                        }
                    }
                }
            } catch (e) { /* best-effort */ }
            return out;
        };
    } catch (e) { /* Java indisponível */ }

    try {
        var FileListFiles = Java.use('java.io.File');
        var prevListFiles = previousImplementation(FileListFiles.listFiles.overload());
        FileListFiles.listFiles.overload().implementation = function () {
            var out = prevListFiles ? prevListFiles.call(this) : this.listFiles();
            try {
                var path = '' + this.getAbsolutePath();
                var dirProbe = artifactDirProbe(path);
                if (dirProbe !== null) { report(dirProbe, path + ' via File.listFiles'); }
                if (out !== null && out !== undefined) {
                    for (var i = 0; i < out.length; i++) {
                        var name = '' + out[i].getName();
                        if (matchesHookFramework(name)) {
                            report('File.listFiles_marker', path + '/' + name);
                        }
                    }
                }
            } catch (e) { /* best-effort */ }
            return out;
        };
    } catch (e) { /* Java indisponível */ }

    try {
        var Os = Java.use('android.system.Os');
        var listdir = Os.listdir.overload('java.lang.String');
        var prevListdir = previousImplementation(listdir);
        listdir.implementation = function (path) {
            var out = prevListdir ? prevListdir.call(this, path) : this.listdir(path);
            try {
                var dirProbe = artifactDirProbe('' + path);
                if (dirProbe !== null) { report(dirProbe, '' + path + ' via Os.listdir'); }
            } catch (e) { /* best-effort */ }
            return out;
        };
    } catch (e) { /* Os.listdir indisponível */ }

    // Runtime.exec / ProcessBuilder — comandos citando frameworks.
    try {
        var Runtime = Java.use('java.lang.Runtime');
        var execString = Runtime.exec.overload('java.lang.String');
        var execArray = Runtime.exec.overload('[Ljava.lang.String;');
        var prevExecString = previousImplementation(execString);
        var prevExecArray = previousImplementation(execArray);
        execString.implementation = function (cmd) {
            try {
                if (matchesHookFramework(cmd)) { report('Runtime.exec', '' + cmd); }
            } catch (e) { /* best-effort */ }
            if (prevExecString) { return prevExecString.call(this, cmd); }
            return this.exec(cmd);
        };
        execArray.implementation = function (cmdArr) {
            var joined = '';
            try { joined = cmdArr.join(' '); } catch (e) { joined = '' + cmdArr; }
            try {
                if (matchesHookFramework(joined)) { report('Runtime.exec[]', joined); }
            } catch (e) { /* best-effort */ }
            if (prevExecArray) { return prevExecArray.call(this, cmdArr); }
            return this.exec(cmdArr);
        };
    } catch (e) { /* Java indisponível */ }

    try {
        var ProcessBuilder = Java.use('java.lang.ProcessBuilder');
        var prevStart = previousImplementation(ProcessBuilder.start);
        ProcessBuilder.start.implementation = function () {
            var cmd = this.command();
            var joined = '';
            try { joined = cmd.toArray().join(' '); } catch (e) { joined = '' + cmd; }
            try {
                if (matchesHookFramework(joined)) { report('ProcessBuilder.start', joined); }
            } catch (e) { /* best-effort */ }
            if (prevStart) { return prevStart.call(this); }
            return this.start();
        };
    } catch (e) { /* Java indisponível */ }

    // Stack traces — só reporta quando existe frame de framework (não
    // vira ruído com logs legítimos do app).
    try {
        var Throwable = Java.use('java.lang.Throwable');
        Throwable.getStackTrace.implementation = function () {
            var frames = this.getStackTrace();
            reportStackHit('Throwable.getStackTrace', frames);
            return frames;
        };
    } catch (e) { /* Java indisponível */ }

    try {
        var Thread = Java.use('java.lang.Thread');
        Thread.getStackTrace.implementation = function () {
            var frames = this.getStackTrace();
            reportStackHit('Thread.getStackTrace', frames);
            return frames;
        };
    } catch (e) { /* Java indisponível */ }
}

// A instalação é adiada: o carregamento do script precisa retornar antes
// que o agente limite o tempo de carga do script.
// Na fase nativa a bridge Java não existe, então os hooks Java ficam
// de fora.
if (RASPILOT_JAVA_ONLY) {
    if (typeof raspilotDeferJava === 'function') {
        raspilotDeferJava(installJavaHooks, 'anti-hooking-detect');
    } else if (typeof raspilotPerformJava === 'function') {
        raspilotPerformJava(installJavaHooks);
    } else if (typeof Java !== 'undefined' && Java.available) {
        Java.perform(installJavaHooks);
    }
}
"""


def _now_iso() -> str:
    """Retorna o timestamp atual em ISO8601 (UTC).

    Returns:
        Ex: ``'2026-10-14T18:00:00+00:00'``.
    """
    return datetime.now(timezone.utc).isoformat()


class AntiHookingCheck:
    """Verifica proteção anti-hooking do app e tenta contorná-la."""

    def __init__(
        self,
        dm: "DeviceManager",
        mode: str = "bypass",
        no_java: bool = False,
        method: str = "auto",
        xposed: Optional["XposedManager"] = None,
    ) -> None:
        """Inicializa o check com o gerenciador de dispositivo.

        Args:
            dm: Instância conectada de ``DeviceManager``.
            mode: ``detect``, ``bypass`` ou ``stealth``.
            no_java: Se True, não tenta carregar hooks Java.
            method: Método do bypass: ``frida``, ``module`` ou ``auto``.
            xposed: Gerenciador do módulo de instrumentação (opcional).
        """
        self.dm = dm
        self.mode = mode
        self.no_java = no_java
        self.method = method or "auto"
        self.xposed = xposed
        self._module_observation: Optional[dict] = None
        self._hook_targets: Tuple[Tuple[str, str], ...] = ()

    def set_hook_targets(self, targets: List[Tuple[str, str]]) -> None:
        """Define métodos do próprio app a observar via módulo.

        A lista vem da análise estática (ASC) do APK sob auditoria —
        achados de ``owner="app"`` no vetor ``hooking`` — e é embutida
        no próximo build do módulo (ver :class:`ModuleConfig.hook_targets`).
        Genérico por construção: funciona com qualquer app, pois os
        alvos são descobertos em tempo de execução a partir do perfil
        estático daquele app específico.

        Args:
            targets: Lista de ``(classe_dalvik, método)``.
        """
        self._hook_targets = tuple(targets)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _frida_port(self) -> int:
        """Retorna a porta real do frida-server configurada no host."""
        value = getattr(self.dm, "frida_port", None)
        return int(value) if isinstance(value, int) else 27999

    def _script_replacements(self, java_only: bool = False) -> Dict[str, str]:
        """Placeholders de configuração injetados nos scripts Frida."""
        return {
            **frida_port_replacements(self.dm),
            "__RASPILOT_JAVA_ONLY__": "true" if java_only else "false",
            "__RASPILOT_PACKAGE_NAME__": getattr(self.dm, "last_spawn_package", None) or "",
        }

    def _baseline(self) -> Optional[dict]:
        """Retorna o baseline somente se ele for um dict válido."""
        value = getattr(self.dm, "baseline", None)
        return value if isinstance(value, dict) else None

    def _shell(self, command: str, timeout: int = 20) -> dict:
        """Executa um comando shell e retorna a resposta estruturada.

        Args:
            command: Comando shell do dispositivo.
            timeout: Timeout em segundos.

        Returns:
            Dict ``{'ok', 'rc', 'stdout', 'stderr'}``.
        """
        return self.dm.run_shell(command, timeout=timeout)

    def _shell_root(self, command: str, timeout: int = 20) -> dict:
        """Executa um comando shell elevando para root quando ``su`` existe.

        Diretórios como ``/data/adb/modules`` e ``/data/adb/lspd`` negam
        leitura ao usuário ``shell`` — sem elevação esse vetor daria
        falso-negativo mesmo com framework instalado.

        Args:
            command: Comando shell do dispositivo.
            timeout: Timeout em segundos.

        Returns:
            Dict ``{'ok', 'rc', 'stdout', 'stderr'}``.
        """
        runner = getattr(self.dm, "run_shell_root", None)
        if callable(runner):
            return runner(command, timeout=timeout)
        # Fake/legado sem suporte: cai no shell comum.
        return self.dm.run_shell(command, timeout=timeout)

    def _pull_apk(self, package_name: str, dest_dir: str) -> List[str]:
        """Baixa o(s) APK(s) do app para o host.

        Delega a :func:`checks.apk_utils.pull_apk` (compartilhado com o
        SSL Pinning) — mantido como método para permitir mock nos testes.

        Args:
            package_name: Package name do app alvo.
            dest_dir: Diretório local de destino.

        Returns:
            Lista de caminhos locais dos APKs baixados (vazia se falhar).
        """
        return pull_apk(self.dm, package_name, dest_dir)

    # ------------------------------------------------------------------
    # Vetores de dispositivo
    # ------------------------------------------------------------------
    def check_hook_framework_packages(self) -> dict:
        """Detecta frameworks de hooking instalados como app.

        Compara a lista de packages do dispositivo com
        :data:`HOOK_PACKAGE_KEYWORDS` (Xposed, LSPosed, EdXposed,
        Substrate, Riru, TaiChi).

        Returns:
            Dict com ``detected``, ``evidence`` (packages), ``details``
            e, em falha de shell, ``error``.
        """
        res = self._shell("pm list packages 2>/dev/null")
        if not res["ok"]:
            return {
                "detected": False,
                "evidence": [],
                "details": "Não foi possível listar packages",
                "error": res["stderr"] or f"rc={res['rc']}",
            }

        found: List[str] = []
        for line in res["stdout"].splitlines():
            pkg = line.replace("package:", "").strip()
            if not pkg:
                continue
            if any(k in pkg.lower() for k in HOOK_PACKAGE_KEYWORDS):
                found.append(pkg)

        detected = bool(found)
        result = {
            "detected": detected,
            "evidence": found,
            "details": (
                f"Frameworks de hooking instalados: {', '.join(found)}"
                if detected
                else "Nenhum framework de hooking (Xposed/LSPosed/Substrate) instalado"
            ),
        }
        logger.debug("check_hook_framework_packages: detected=%s evidence=%s", detected, found)
        return result

    def check_hook_modules_on_device(self) -> dict:
        """Detecta módulos de frameworks de hooking em ``/data/adb``.

        Lista ``/data/adb/modules`` (módulos Magisk/Zygisk com tema de
        hooking, ex: ``zygisk_lsposed``), verifica o diretório de dados
        do LSPosed (``/data/adb/lspd``) e, para cada módulo encontrado,
        lê o ``module.prop`` (raiz) para reportar nome/versão — evidência
        que costuma faltar no relatório quando só o path aparece.

        Returns:
            Dict com ``detected``, ``evidence`` (paths com versão quando
            disponível), ``frameworks`` (nomes/versões) e ``details``.
        """
        evidence: List[str] = []
        frameworks: List[str] = []

        res = self._shell_root("ls /data/adb/modules 2>/dev/null")
        matched_dirs: List[str] = []
        if res["ok"] and res["stdout"]:
            for line in res["stdout"].splitlines():
                name = line.strip()
                if name and any(k in name.lower() for k in HOOK_MODULE_KEYWORDS):
                    matched_dirs.append(name)

        for name in matched_dirs:
            entry = f"/data/adb/modules/{name}"
            prop = self._shell_root(
                f"grep -E '^(name|version)=' /data/adb/modules/{name}/module.prop "
                "2>/dev/null"
            )
            if prop["ok"] and prop["stdout"]:
                fields = {}
                for line in prop["stdout"].splitlines():
                    key, sep, value = line.partition("=")
                    if sep:
                        fields[key.strip()] = value.strip()
                label = " ".join(
                    v for v in (fields.get("name"), fields.get("version")) if v
                ).strip()
                if label:
                    entry = f"{entry} ({label})"
                    frameworks.append(label)
            evidence.append(entry)

        res = self._shell_root("ls /data/adb/lspd 2>/dev/null")
        if res["ok"] and res["stdout"]:
            evidence.append("/data/adb/lspd (dados do LSPosed)")

        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "frameworks": frameworks,
            "details": (
                f"Módulos de hooking no dispositivo: {'; '.join(evidence)}"
                if detected
                else "Nenhum módulo de framework de hooking em /data/adb"
            ),
        }
        logger.debug("check_hook_modules_on_device: detected=%s evidence=%s", detected, evidence)
        return result

    def check_hook_libraries(
        self, session: Optional[object] = None, pid: Optional[int] = None
    ) -> dict:
        """Enumera libs de frameworks de hooking no processo alvo.

        Usa a sessão Frida (visão de dentro do processo, sem depender de
        permissão do ``shell`` em ``/proc``) e, se ela não estiver
        disponível, faz fallback para ``/proc/<pid>/maps`` com elevação.

        Args:
            session: Sessão Frida ativa sobre o app alvo (opcional).
            pid: PID do processo alvo para o fallback via ``/proc``.

        Returns:
            Dict com ``detected``, ``evidence`` (nomes de módulos),
            ``source`` ('processo'|'/proc/<pid>/maps'|None) e ``details``.
            Em erro de enumeração sem fallback: ``detected=False`` + ``error``.
        """
        if session is None and pid is None:
            return {
                "detected": False,
                "evidence": [],
                "source": None,
                "details": "Sem sessão nem pid para enumerar módulos",
                "skipped": True,
            }

        evidence: List[str] = []
        errors: List[str] = []
        source: Optional[str] = None
        session_ok = False

        if session is not None:
            try:
                for name in enumerate_module_names(session):
                    if name and any(k in name.lower() for k in HOOK_MODULE_KEYWORDS):
                        if name not in evidence:
                            evidence.append(name)
                session_ok = True
                source = "processo"
            except Exception as exc:
                # Processo morto destrói a sessão ("session is gone") — o
                # alvo já saiu de cena, não é falha do check em si. Estado
                # desconhecido (None) não confirma a saída.
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    return {
                        "detected": False,
                        "evidence": [],
                        "source": None,
                        "details": "processo encerrou antes da enumeração de módulos",
                        "skipped": True,
                    }
                errors.append(f"enumeração via Frida: {exc}")

        # Fallback só quando a visão de dentro do processo falhou.
        if not session_ok and pid is not None:
            res = self._shell_root(f"cat /proc/{pid}/maps 2>/dev/null")
            if res["ok"] and res["stdout"]:
                for line in res["stdout"].splitlines():
                    tokens = line.split()
                    path = tokens[-1] if tokens else ""
                    if path.startswith("/") and any(
                        k in path.lower() for k in HOOK_MODULE_KEYWORDS
                    ):
                        if path not in evidence:
                            evidence.append(path)
                source = "/proc/<pid>/maps"
            elif res["stderr"]:
                errors.append(res["stderr"])

        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "source": source if detected else None,
            "details": (
                f"Libs de frameworks de hooking no processo: {evidence}"
                if detected
                else "Nenhuma lib de framework de hooking no processo alvo"
            ),
        }
        if errors and not detected:
            result["error"] = "; ".join(errors)
        logger.debug("check_hook_libraries: detected=%s evidence=%s", detected, evidence)
        return result

    # ------------------------------------------------------------------
    # Detecção estática
    # ------------------------------------------------------------------
    def detect_static(
        self, package_name: str, apk_path: Optional[str] = None
    ) -> dict:
        """Detecta assinaturas anti-hook no APK do app.

        Procura as classes/strings que SDKs anti-RASP usam para checar
        frameworks de hooking (Xposed, LSPosed, EdXposed, Substrate,
        hooks inline e Frida).

        Args:
            package_name: Package name do app alvo.
            apk_path: Caminho opcional de um APK local (pula o ``adb pull``).

        Returns:
            Dict com ``static_detected`` (bool), ``types`` (lista),
            ``primary`` (tipo principal ou ``None``), ``evidence`` e,
            em falha de pull, ``error``.
        """
        with tempfile.TemporaryDirectory(prefix="raspilot_hook_") as tmp:
            if apk_path:
                apks = [apk_path]
            else:
                apks = self._pull_apk(package_name, tmp)
                if not apks:
                    return {
                        "static_detected": False,
                        "types": [],
                        "primary": None,
                        "evidence": [],
                        "error": f"Não foi possível obter o APK de {package_name}",
                    }

            all_found: Dict[str, List[str]] = {}
            for apk in apks:
                try:
                    found = scan_apk(apk, STATIC_SIGNATURES)
                except zipfile.BadZipFile as exc:
                    logger.warning("APK inválido: %s", exc)
                    continue
                for sig_type, evidences in found.items():
                    all_found.setdefault(sig_type, []).extend(evidences)

        if not all_found:
            return {
                "static_detected": False,
                "types": [],
                "primary": None,
                "evidence": [],
                "details": "Nenhuma assinatura de framework anti-hook no APK",
            }

        chosen = sorted(
            all_found.keys(),
            key=lambda t: STATIC_PRIORITY.index(t) if t in STATIC_PRIORITY else 99,
        )[0]
        evidence = [f"[{t}] {e}" for t, items in all_found.items() for e in items]

        result = {
            "static_detected": True,
            "types": sorted(all_found.keys()),
            "primary": chosen,
            "evidence": evidence,
            "details": f"Assinaturas anti-hook no APK (principal: {chosen})",
        }
        logger.info("Assinaturas anti-hook detectadas: type=%s", chosen)
        return result

    # ------------------------------------------------------------------
    # Observação de detecção pelo app
    # ------------------------------------------------------------------
    def check_hook_detection_in_app(
        self,
        session: object,
        on_script_loaded: Optional[object] = None,
        window: int = 12,
        pid: Optional[int] = None,
        package_name: Optional[str] = None,
        logcat_mark: Optional[int] = None,
    ) -> dict:
        """Observa se o app alvo executa checagens anti-hook em runtime.

        Injeta um script de observação que registra (sem bloquear)
        ``Class.forName``/``ClassLoader.loadClass`` de classes de
        frameworks, ``File.exists`` em paths de frameworks e de ``/proc``,
        ``Runtime.exec``/``ProcessBuilder`` com strings de frameworks,
        buscas nativas (``strstr``/``strcmp``/``memcmp``), abertura de
        ``/proc/self/maps`` e ``/proc/self/status`` e stack traces com
        frames de frameworks.

        Sinais considerados fortes (qualquer um define ``detected=True``):
        tudo, exceto a leitura de ``maps``/``status``, que isoladamente
        tem uso legítimo e vira apenas ``weak_signals``. Se o app se
        encerrar durante a janela (reação típica de RASP), isso também é
        sinal forte.

        Args:
            session: Sessão Frida ativa sobre o app alvo.
            on_script_loaded: Callback chamado logo após ``script.load()``
                — usado para ``resume`` de spawn suspenso.
            window: Janela de observação em segundos.
            pid: PID do processo alvo (para monitorar se o app morre).
            package_name: Package name (melhora o filtro da causa da
                morte via logcat quando o processo encerra).

        Returns:
            Dict com ``detected`` (bool), ``detection_methods_found``,
            ``strong_signals``, ``weak_signals``, ``app_alive_at_end`` e
            ``death_cause`` (dict|None — evidências externas da morte).
        """
        found: List[str] = []
        strong: List[str] = []
        weak: List[str] = []
        script = None
        java_script = None
        kill_script = None
        java_load_error: Optional[str] = None
        stealth_loaded: List[tuple] = []
        resumed = False
        died_after: Optional[int] = None

        def add_signal(method: str, detail: str) -> None:
            entry = f"{method}: {detail}"
            if entry in found:
                return
            found.append(entry)
            bucket = weak if method in WEAK_DETECTION_METHODS else strong
            bucket.append(entry)
            logger.info("App executou checagem anti-hook -> %s", entry)

        def on_message(message, data):  # noqa: ANN001 - assinatura frida
            if message.get("type") == "send":
                payload = message.get("payload", {})
                if payload.get("type") == "hook-detection-error":
                    # Diagnóstico do próprio script (hook não instalou) —
                    # não é uma checagem anti-hook do app.
                    logger.warning(
                        "Hook de observação anti-hook não instalou: %s",
                        payload.get("message"),
                    )
                    return
                if payload.get("type") == "app-kill":
                    # Quem matou o processo (kill_trace.js) — sinal forte
                    # apenas quando há chamada/pilha; o prelúdio de
                    # carregamento não é um kill.
                    text = str(payload.get("message") or "")
                    if _is_actual_kill(text):
                        add_signal("app_kill", text)
                    return
                if payload.get("type") == "raspilot-kill-trace-ready":
                    logger.debug("kill_trace carregado: %s", payload.get("message"))
                    return
                if payload.get("type") == "bypass-evidence":
                    # Evidência de neutralização vinda de uma camada de
                    # bypass carregada junto: não é checagem do app.
                    text = str(payload.get("message") or "")
                    if text:
                        logger.debug("Bypass já neutralizou: %s", text)
                    return
                if payload.get("type") in (
                    "raspilot-script-error", "hook-detection-error"
                ):
                    logger.warning(
                        "Erro em script anti-hook: %s", payload.get("message")
                    )
                    return
                if payload.get("type") != "hook-detection":
                    return
                add_signal(payload.get("method", "?"), payload.get("detail", ""))
            elif message.get("type") == "error":
                logger.debug("Erro no script anti-hook: %s", message.get("description"))

        try:
            if self.mode == "stealth":
                stealth_loaded = load_stealth(
                    session,
                    on_message=on_message,
                    replacements=self._script_replacements(),
                    include_proc_filter=True,
                )
            # Fase 1 (antes do resume): hooks nativos, sem bridge Java.
            script = load_script(
                session, HOOK_DETECTION_SCRIPT, on_message=on_message,
                name="raspilot-hook-detect-native",
                replacements=self._script_replacements(java_only=False),
                with_java_bridge=False,
                load_timeout=5.0,
            )
            if on_script_loaded is not None:
                on_script_loaded()
                resumed = True
            # Fase 2 (após o resume): hooks Java, com o app rodando.
            if self.no_java:
                java_load_error = None
            else:
                try:
                    java_script = load_script(
                        session, HOOK_DETECTION_SCRIPT, on_message=on_message,
                        name="raspilot-hook-detect-java",
                        replacements=self._script_replacements(java_only=True),
                        with_java_bridge=True,
                        load_timeout=5.0,
                    )
                except Exception as exc:
                    java_load_error = str(exc)
                    logger.warning(
                        "Hooks Java anti-hook não carregaram: %s", exc
                    )
                    safe_detach(session)
            if java_load_error is None and not self.no_java:
                # Diagnóstico de kill (usa Java) carregado por último.
                try:
                    kill_script = load_script_file(
                        session, KILL_TRACE_SCRIPT, on_message=on_message,
                        name="raspilot-kill-trace", load_timeout=3.0,
                    )
                except Exception:
                    logger.debug("kill_trace.js indisponível na observação", exc_info=True)
            for elapsed in range(max(1, int(window))):
                time.sleep(OBSERVATION_POLL_INTERVAL)
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    died_after = elapsed + 1
                    logger.info(
                        "Processo %s encerrou durante a observação (~%ss)", pid, died_after
                    )
                    break
        except Exception as exc:
            logger.warning("Falha ao observar checagens anti-hook no app", exc_info=True)
            logcat = analyze_since(self.dm, logcat_mark, package_name, pid)
            baseline = self._baseline()
            failure = classify_failure(logcat, baseline)
            death_cause = None
            app_alive: Optional[bool] = None
            if pid is not None:
                try:
                    app_alive = self.dm.is_app_alive(pid)
                except Exception:
                    app_alive = None
            if app_alive is False:
                try:
                    death_cause = self.dm.capture_death_cause(
                        pid=pid, package=package_name
                    )
                except Exception:
                    logger.debug("Falha ao capturar morte na falha de script", exc_info=True)

            agent_terminated = bool(
                logcat.get("agent_terminated")
                or failure.get("kind") == "rasp_agent_terminated"
            )
            hook_signals = _logcat_hook_signals(logcat)
            if agent_terminated and not hook_signals:
                return {
                    "detected": False,
                    "detection_methods_found": [],
                    "strong_signals": [],
                    "weak_signals": [],
                    "app_alive_at_end": app_alive,
                    "observed": False,
                    "observation_status": "inconclusive",
                    "death_cause": death_cause,
                    "death_classification": "agent_terminated",
                    "baseline": baseline,
                    "logcat": logcat,
                    "logcat_evidence": format_evidence(logcat),
                    "session_unsafe": True,
                    "error": (
                        "o agente de instrumentação terminou dentro do processo "
                        "alvo; a observação é inconclusiva"
                    ),
                }
            if hook_signals:
                for entry in hook_signals:
                    method, _, detail = entry.partition(": ")
                    add_signal(method, detail)
                if app_alive is False:
                    add_signal(
                        "app_terminated",
                        "sessão encerrada durante o carregamento (reação do RASP)",
                    )
                    if death_cause:
                        add_signal(
                            "app_kill_external", death_cause.get("summary", "?")
                        )
                return {
                    "detected": True,
                    "detection_methods_found": found,
                    "strong_signals": strong,
                    "weak_signals": weak,
                    "app_alive_at_end": app_alive,
                    "observed": True,
                    "observation_status": "rasp_reaction",
                    "death_cause": death_cause,
                    "death_classification": "rasp_reaction",
                    "baseline": baseline,
                    "logcat": logcat,
                    "logcat_evidence": format_evidence(logcat),
                    "details": (
                        "Sessão encerrada durante o carregamento com evidência de "
                        "segurança no logcat — reação anti-hook"
                    ),
                }

            kind = str(failure.get("kind", "unknown"))
            status = "error" if kind in ("unknown", "unknown_death") else kind
            if kind == "start_timeout":
                error = (
                    "app morto por ActivityManager start timeout enquanto o script "
                    "era carregado (instrumentação); reduza o trabalho antes do resume"
                )
            elif kind == "baseline_death":
                error = "app encerrou no baseline sem instrumentação; observação inconclusiva"
            elif kind == "instrumentation_crash":
                error = (
                    "app encerrou por crash/ANR sem evidência de segurança no logcat "
                    "(possível crash da instrumentação)"
                )
            else:
                error = f"sessão encerrada antes da instalação dos hooks: {exc}"
            return {
                "detected": False,
                "detection_methods_found": [],
                "strong_signals": [],
                "weak_signals": [],
                "app_alive_at_end": app_alive,
                "observed": False,
                "observation_status": status,
                "death_cause": death_cause,
                "death_classification": kind,
                "baseline": baseline,
                "logcat": logcat,
                "logcat_evidence": format_evidence(logcat),
                "session_unsafe": True,
                "error": error,
            }
        finally:
            safe_unload(script)
            safe_unload(java_script)
            safe_unload(kill_script)
            unload_stealth(stealth_loaded)
            if not resumed and on_script_loaded is not None:
                # Garante que um spawn suspenso nunca fique travado.
                try:
                    on_script_loaded()
                except Exception:
                    logger.debug("Falha no resume de emergência", exc_info=True)

        logcat = analyze_since(self.dm, logcat_mark, package_name, pid)
        baseline = self._baseline()
        baseline_died = bool(
            baseline and baseline.get("available") and baseline.get("alive_at_end") is False
        )
        baseline_healthy = bool(
            baseline and baseline.get("available") and baseline.get("alive_at_end") is True
        )
        if died_after is None and pid is not None:
            time.sleep(max(0.0, POST_WINDOW_RECHECK_SECONDS))
            try:
                if self.dm.is_app_alive(pid) is False:
                    died_after = max(1, int(window))
                    logger.info("Processo %s morreu após a janela de observação", pid)
            except Exception:
                logger.debug("Falha na rechecagem de vida", exc_info=True)

        # Evidências de segurança observadas apenas no logcat. TLS/Frida/
        # root/emulador/debug ficam de fora: são sintomas de outros
        # vetores, não de anti-hooking. Uma linha por categoria.
        for entry in _logcat_hook_signals(logcat):
            method, _, detail = entry.partition(": ")
            add_signal(method, detail)
        if logcat.get("agent_terminated") and not strong:
            # Falha da instrumentação (o agente quebrou dentro do
            # processo), sem nenhum sinal anti-hook próprio já capturado:
            # é contexto, não checagem anti-hook do app. Quando há sinais
            # fortes, a morte do agente é consequência da detecção, e não
            # invalida a evidência.
            observation_note = (
                "o agente de instrumentação terminou dentro do processo "
                "alvo; a observação é inconclusiva"
            )
        else:
            observation_note = None

        death_cause: Optional[dict] = None
        death_classification: Optional[str] = None
        observation_status = "ok"
        error: Optional[str] = None
        app_alive = died_after is None

        if observation_note:
            observation_status = "inconclusive"
            error = observation_note
        elif app_alive and self.no_java and not strong:
            observation_status = "native_only"
            error = (
                "hooks Java desativados (--no-java); a observação nativa não "
                "encontrou checagem anti-hook"
            )
        elif app_alive and java_load_error and not strong:
            observation_status = "error"
            error = (
                "hooks Java de observação não carregaram e nenhuma checagem "
                f"anti-hook foi observada: {java_load_error}"
            )

        if not app_alive:
            try:
                death_cause = self.dm.capture_death_cause(
                    pid=pid, package=package_name
                )
            except Exception:
                logger.debug("Falha ao capturar causa da morte", exc_info=True)

            logcat_death = logcat.get("death") or {}
            logcat_rasp = bool(_logcat_hook_signals(logcat))
            kill_traced = any(item.startswith("app_kill") for item in strong)
            agent_terminated = bool(logcat.get("agent_terminated"))

            if agent_terminated and not strong:
                # O agente caiu dentro do processo sem sinal anti-hook
                # próprio: falha da instrumentação, não reação anti-hook.
                death_classification = "agent_terminated"
                observation_status = "inconclusive"
                error = (
                    "o agente de instrumentação terminou dentro do processo "
                    "alvo; não é possível atribuir a morte ao RASP"
                )
            elif agent_terminated:
                # Sinal anti-hook já capturado antes da queda do agente:
                # a morte é consequência da detecção, não a invalida.
                death_classification = "rasp_kill"
            elif kill_traced:
                death_classification = "rasp_kill"
            elif baseline_died:
                # Já morria sozinho no baseline: não é possível isolar uma
                # reação anti-hook da instrumentação.
                death_classification = "baseline_death"
                observation_status = "baseline_death"
                error = (
                    "app encerrou no baseline sem instrumentação; não é possível "
                    "isolar uma reação anti-hook"
                )
            elif logcat_rasp:
                death_classification = "rasp_reaction"
            elif logcat.get("available") and logcat_death.get("kind") in ("crash", "anr"):
                if baseline_healthy and logcat.get("crash_origin") == "app":
                    # O app sobreviveu sem instrumentação e morreu com ela,
                    # e o backtrace aponta código do próprio app: a
                    # instrumentação foi o gatilho e o app bloqueou a
                    # auditoria — o que uma proteção eficaz faz. Exige
                    # atribuição POSITIVA: origem "unknown" (backtrace não
                    # capturado) não distingue reação do app de crash
                    # causado pela própria instrumentação.
                    death_classification = "rasp_reaction"
                else:
                    # Sem baseline que prove que o app é estável sozinho —
                    # ou sem backtrace que atribua a queda ao app — a
                    # causa da morte não pode ser atribuída.
                    death_classification = "instrumentation_crash"
                    observation_status = "crashed"
                    error = (
                        "app encerrou por crash/ANR sem evidência de segurança no logcat "
                        "(possível crash da instrumentação)"
                    )
            else:
                death_classification = "unclassified_death"

            if death_classification in ("rasp_kill", "rasp_reaction"):
                add_signal(
                    "app_terminated",
                    f"processo encerrou ~{died_after}s após resume "
                    f"({death_classification})",
                )
                if death_cause:
                    add_signal("app_kill_external", death_cause.get("summary", "?"))
            elif death_classification == "unclassified_death" and not strong:
                # Sem classificação atribuível, a morte não é evidência
                # anti-hook: fica inconclusiva em vez de virar sinal forte.
                observation_status = "inconclusive"
                error = (
                    "app encerrou durante a observação sem classificação "
                    "atribuível ao RASP; resultado inconclusivo"
                )

        # O app bloquear a auditoria é evidência de proteção: tanto uma
        # checagem observada quanto a terminação do processo contam.
        detected = (
            bool(strong) or death_classification in ("rasp_kill", "rasp_reaction")
        ) and observation_status != "inconclusive"
        result = {
            "detected": detected,
            "detection_methods_found": found,
            "strong_signals": strong,
            "weak_signals": weak,
            "app_alive_at_end": app_alive,
            "observed": True,
            "observation_status": observation_status,
            "death_cause": death_cause,
            "death_classification": death_classification,
            "baseline": baseline,
            "logcat": logcat,
            "logcat_evidence": format_evidence(logcat),
            "java_load_error": java_load_error,
            "java_skipped": bool(self.no_java),
            "stealth_used": bool(stealth_loaded),
            "session_unsafe": bool(java_load_error),
            "details": (
                f"App executou checagens anti-hook: {'; '.join(strong)}"
                if strong
                else (
                    "Apenas sinais fracos (leitura de maps/status), "
                    "sem checagem anti-hook forte observada"
                    if weak
                    else "App não executou nenhuma checagem anti-hook observada"
                )
            ),
        }
        if error:
            result["error"] = error
        logger.info(
            "check_hook_detection_in_app: detected=%s strong=%s weak=%s death=%s",
            detected, len(strong), len(weak), death_classification,
        )
        return result

    # ------------------------------------------------------------------
    # Bypass
    # ------------------------------------------------------------------
    def attempt_bypass(self, package_name: str, window: int = 12) -> dict:
        """Tenta neutralizar as checagens anti-hook do app.

        Espawna o app com Frida, carrega o
        ``scripts/anti_hooking_bypass.js`` (oculta classes/paths/
        strings de frameworks, filtra ``/proc/self/maps`` e zera
        ``TracerPid``) e coleta logs pela janela informada.

        Sucesso exige evidência real de neutralização **e** o app
        permanecendo vivo: morte durante o bypass significa que o RASP
        detectou a injeção por outro vetor e o bypass não venceu.

        Args:
            package_name: Package name do app alvo.
            window: Janela de observação em segundos.

        Returns:
            Dict com ``success`` (bool), ``bypass_logs``, ``effective_logs``,
            ``app_alive_at_end`` (bool) e ``error`` (str|None).
        """
        bypass_logs: List[str] = []
        bypass_evidence: List[str] = []
        session = None
        script = None
        java_script = None
        boot_java_script = None
        proc_script = None
        kill_script = None
        java_load_error: Optional[str] = None
        boot_java_error: Optional[str] = None
        stealth_loaded: List[tuple] = []
        died_after: Optional[int] = None
        resumed = False
        pid: Optional[int] = None

        def on_message(message, data):  # noqa: ANN001 - assinatura frida
            if message.get("type") == "send":
                payload = message.get("payload", {})
                ptype = payload.get("type")
                if ptype == "app-kill":
                    text = str(payload.get("message") or "")
                    if _is_actual_kill(text):
                        msg = "app-kill: " + text
                        if msg not in bypass_logs:
                            bypass_logs.append(msg)
                    else:
                        logger.debug("Evento de kill_trace sem pilha ignorado: %s", text)
                    return
                if ptype == "raspilot-kill-trace-ready":
                    logger.debug("kill_trace carregado: %s", payload.get("message"))
                    return
                if ptype == BYPASS_EVIDENCE_TYPE:
                    msg = payload.get("message", "")
                    if msg and msg not in bypass_evidence:
                        bypass_evidence.append(msg)
                    if msg and msg not in bypass_logs:
                        bypass_logs.append(msg)
                    return
                if ptype == "raspilot-neutralized":
                    msg = payload.get("message", "")
                    if msg and msg not in bypass_evidence:
                        bypass_evidence.append(msg)
                    if msg and msg not in bypass_logs:
                        bypass_logs.append(msg)
                    return
                if ptype == "raspilot-script-error":
                    msg = f"[script-error] {payload.get('message', '')}"
                    if msg not in bypass_logs:
                        bypass_logs.append(msg)
                    return
                if ptype != "raspilot-hooking-bypass":
                    return
                msg = payload.get("message", "")
                if msg and msg not in bypass_logs:
                    bypass_logs.append(msg)
            elif message.get("type") == "error":
                desc = message.get("description", "")
                if desc:
                    bypass_logs.append(f"[script-error] {desc}")

        logcat_mark = get_logcat_mark(self.dm)
        try:
            # Spawn suspenso: instala os hooks ANTES do app rodar, para
            # não perder as checagens anti-hook da inicialização.
            session = self.dm.spawn_app(package_name, resume=False)
            if self.mode == "stealth":
                stealth_loaded = load_stealth(
                    session,
                    on_message=on_message,
                    replacements=self._script_replacements(),
                    include_proc_filter=True,
                )
            # Fase 1 (antes do resume): hooks nativos de bypass e filtro
            # de /proc, sem bridge Java.
            script = load_script_file(
                session, HOOK_BYPASS_SCRIPT, on_message=on_message,
                replacements=self._script_replacements(java_only=False),
                with_java_bridge=False,
                load_timeout=5.0,
            )
            proc_loaded = any(
                path == PROC_FILTER_SCRIPT for path, _ in stealth_loaded
            )
            if not proc_loaded:
                proc_script = load_script_file(
                    session, PROC_FILTER_SCRIPT, on_message=on_message,
                    replacements=self._script_replacements(java_only=False),
                    with_java_bridge=False,
                    load_timeout=5.0,
                )
            # Fase Java "boot" antes do resume: os hooks de Class.forName,
            # File, Runtime e ClassLoader são instalados já se a bridge
            # estiver pronta. Timeout curto; qualquer falha cai na fase
            # pós-resume (fallback) sem deixar o spawn suspenso.
            if not self.no_java:
                try:
                    boot_java_script = load_script_file(
                        session, HOOK_BYPASS_SCRIPT, on_message=on_message,
                        replacements=self._script_replacements(java_only=True),
                        with_java_bridge=True,
                        name="raspilot-hook-bypass-boot",
                        load_timeout=PRE_RESUME_JAVA_TIMEOUT,
                    )
                except Exception as exc:
                    boot_java_error = str(exc)
                    logger.debug(
                        "Fase Java boot do bypass anti-hook indisponível: %s", exc
                    )
            self.dm.resume_app()
            resumed = True
            pid = self.dm.last_spawn_pid or self.dm.get_app_pid(package_name)
            # Fase 2 (após o resume): hooks Java de bypass.
            try:
                java_script = load_script_file(
                    session, HOOK_BYPASS_SCRIPT, on_message=on_message,
                    replacements=self._script_replacements(java_only=True),
                    with_java_bridge=True,
                    name="raspilot-hook-bypass-java",
                    load_timeout=5.0,
                )
            except Exception as exc:
                java_load_error = str(exc)
                logger.warning("Hooks Java do bypass não carregaram: %s", exc)
                safe_detach(session)
            if java_load_error is None:
                # Diagnóstico de kill carregado por último.
                try:
                    kill_script = load_script_file(
                        session, KILL_TRACE_SCRIPT, on_message=on_message,
                        load_timeout=3.0,
                    )
                except Exception:
                    logger.debug("kill_trace.js indisponível no bypass", exc_info=True)
            for elapsed in range(max(1, int(window))):
                time.sleep(OBSERVATION_POLL_INTERVAL)
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    died_after = elapsed + 1
                    logger.info(
                        "Processo %s encerrou durante o bypass anti-hook (~%ss)",
                        pid, died_after,
                    )
                    break
        except Exception as exc:
            logger.warning("Bypass anti-hook falhou", exc_info=True)
            pid = locals().get("pid") or self.dm.last_spawn_pid
            logcat = analyze_since(self.dm, logcat_mark, package_name, pid)
            failure = classify_failure(logcat, self._baseline())
            app_alive: Optional[bool] = None
            death_cause = None
            if pid is not None:
                try:
                    app_alive = self.dm.is_app_alive(pid)
                except Exception:
                    app_alive = None
            if app_alive is False:
                try:
                    death_cause = self.dm.capture_death_cause(
                        pid=pid, package=package_name
                    )
                except Exception:
                    logger.debug("Falha ao capturar morte no bypass", exc_info=True)

            if app_alive is False:
                bypass_logs.append("app_terminated: processo morreu durante o bypass")
                if death_cause:
                    bypass_logs.append(
                        "death_cause: " + str(death_cause.get("summary", "?"))
                    )

            # Reação do RASP específica do vetor durante o carregamento.
            # Agente derrubado/instrumentação são inconclusivos, não
            # "proteção resistiu".
            agent_terminated = bool(
                logcat.get("agent_terminated")
                or failure.get("kind") == "rasp_agent_terminated"
            )
            hook_signals = _logcat_hook_signals(logcat)
            if (
                failure.get("is_rasp")
                and hook_signals
                and app_alive is False
            ):
                return {
                    "success": False,
                    "blocked": True,
                    "bypass_logs": bypass_logs,
                    "effective_logs": [],
                    "app_alive_at_end": False,
                    "death_cause": death_cause,
                    "logcat": logcat,
                    "logcat_evidence": format_evidence(logcat),
                    "error": None,
                }

            kind = (
                "agent_terminated"
                if agent_terminated
                else str(failure.get("kind", "unknown"))
            )
            status = "error" if kind in ("unknown", "unknown_death") else kind
            if kind == "start_timeout":
                error = (
                    "app morto por ActivityManager start timeout durante o bypass "
                    "(instrumentação); reduza o trabalho antes do resume"
                )
            elif kind == "baseline_death":
                error = "app encerrou no baseline sem instrumentação; bypass inconclusivo"
            elif kind == "instrumentation_crash":
                error = (
                    "app encerrou por crash/ANR sem evidência de segurança no logcat "
                    "(possível crash da instrumentação)"
                )
            else:
                error = str(exc)
            return {
                "success": False,
                "blocked": False,
                "bypass_logs": bypass_logs,
                "effective_logs": [],
                "app_alive_at_end": app_alive if app_alive is not None else True,
                "death_cause": death_cause,
                "logcat": logcat,
                "logcat_evidence": format_evidence(logcat),
                "error": error,
            }
        finally:
            if not resumed and session is not None:
                # Nunca deixar um spawn suspenso preso quando a fase
                # falha antes do resume (ex: script nativo não carrega).
                try:
                    self.dm.resume_app()
                except Exception:
                    logger.debug("Falha no resume de emergência do bypass", exc_info=True)
            safe_unload(script)
            safe_unload(java_script)
            safe_unload(boot_java_script)
            safe_unload(proc_script)
            safe_unload(kill_script)
            unload_stealth(stealth_loaded)
            if session is not None:
                safe_detach(session)

        # Rechecagem tardia após o teardown: kills de RASP podem chegar
        # alguns segundos depois da janela.
        if died_after is None and pid is not None:
            time.sleep(max(0.0, POST_WINDOW_RECHECK_SECONDS))
            try:
                if self.dm.is_app_alive(pid) is False:
                    died_after = max(1, int(window))
                    logger.info("Processo %s morreu após o bypass anti-hook", pid)
            except Exception:
                logger.debug("Falha na rechecagem de vida do bypass", exc_info=True)

        if died_after is not None:
            bypass_logs.append(
                f"app_terminated: processo encerrou ~{died_after}s após resume"
            )
            try:
                death_cause = self.dm.capture_death_cause(
                    pid=pid, package=package_name
                )
                bypass_logs.append(
                    "death_cause: " + str(death_cause.get("summary", "?"))
                )
            except Exception:
                logger.debug("Falha ao capturar causa da morte", exc_info=True)
                death_cause = None
        else:
            death_cause = None

        # Evidência real: logs que comprovam checagem neutralizada.
        # Evidência de bypass exige que a checagem do app tenha sido de
        # fato exercitada. O self-report do hook ("hookado", "carregado")
        # prova apenas que a instrumentação está ativa — não que o app
        # foi enganado.
        effective = list(bypass_evidence) or [
            log for log in bypass_logs
            if any(marker in log for marker in BYPASS_EVIDENCE_MARKERS)
            and "hookado" not in log
            and not log.endswith("carregado")
        ]
        # Tri-state: sem PID não há como confirmar que o app sobreviveu.
        alive: Optional[bool] = None if pid is None else (died_after is None)
        exercised = bool(effective)
        success: Optional[bool] = True if exercised and alive is True else None
        skipped_reason: Optional[str] = None
        logcat = analyze_since(
            self.dm, logcat_mark, package_name, locals().get("pid")
        )
        # O app bloqueou a auditoria: encerrou com a instrumentação e a
        # causa é atribuível ao RASP. Isso é uma conclusão sobre a
        # proteção (ela resistiu), não uma etapa que não rodou.
        failure = classify_failure(logcat, self._baseline())
        hook_signals = _logcat_hook_signals(logcat)
        agent_terminated = bool(
            (
                logcat.get("agent_terminated")
                or failure.get("kind") == "rasp_agent_terminated"
            )
            and not hook_signals
        )
        blocked = bool(
            alive is False
            and failure.get("is_rasp")
            and not agent_terminated
        )
        death_kind = (
            "agent_terminated"
            if agent_terminated
            else str(failure.get("kind", "unknown"))
        )
        error: Optional[str] = None
        if alive is True and java_load_error:
            # Hooks Java são essenciais para o anti-hooking; neutralizar
            # só a camada nativa não permite afirmar que o bypass venceu.
            success = False
            error = f"hooks Java do bypass não carregaram: {java_load_error}"
        elif alive is None:
            success = None
            skipped_reason = (
                "não foi possível confirmar se o app sobreviveu ao bypass"
            )
        elif not alive:
            # O app encerrou durante o bypass. Só é "bloqueou a
            # auditoria" quando a morte é atribuível ao RASP; uma morte
            # sem causa atribuível deixa o bypass inconclusivo — nunca
            # vira evidência forte de anti-hook.
            if blocked:
                success = False
                error = (
                    "o app bloqueou o bypass: encerrou durante a execução "
                    "do bypass (reação do RASP)"
                )
            elif death_kind == "instrumentation_crash":
                success = None
                skipped_reason = (
                    "o app encerrou o agente de instrumentação durante o "
                    "bypass; resultado inconclusivo"
                )
            elif death_kind in ("baseline_death", "start_timeout"):
                success = None
                skipped_reason = (
                    f"app encerrou durante o bypass sem reação RASP "
                    f"atribuível ({death_kind}); resultado inconclusivo"
                )
            else:
                success = None
                skipped_reason = (
                    "app encerrou durante o bypass sem classificação "
                    f"atribuível ao RASP ({death_kind}); resultado inconclusivo"
                )
        elif not exercised:
            # O app sobreviveu, mas nenhuma checagem anti-hook foi
            # neutralizada: o bypass não foi exercitado. Isso é
            # inconclusivo, não derrota da proteção — o mesmo critério
            # já aplicado ao bypass via módulo.
            success = None
            skipped_reason = (
                "bypass não exercitado: nenhuma checagem anti-hook "
                "neutralizada durante a janela"
            )

        result = {
            "success": success,
            "blocked": blocked,
            "bypass_logs": bypass_logs,
            "effective_logs": effective,
            "exercised": exercised,
            "evidence_strength": "neutralized" if exercised else "none",
            "skipped_reason": skipped_reason,
            "app_alive_at_end": alive,
            "death_cause": death_cause,
            "logcat": logcat,
            "logcat_evidence": format_evidence(logcat),
            "java_load_error": java_load_error,
            "boot_java_loaded": boot_java_script is not None,
            "boot_java_error": boot_java_error,
            "stealth_used": bool(stealth_loaded),
            "error": error,
        }
        logger.info(
            "Bypass anti-hook: success=%s evidências=%s alive=%s",
            success, len(effective), alive,
        )
        return result

    # ------------------------------------------------------------------
    # Bypass via módulo do dispositivo
    # ------------------------------------------------------------------
    def module_available(self) -> bool:
        """Informa se o bypass via módulo pode ser usado.

        Returns:
            True quando há framework de hooking no dispositivo e o
            método escolhido permite o uso do módulo.
        """
        if self.method == "frida":
            return False
        if self.xposed is None:
            return False
        framework = self.xposed.detect()
        return bool(framework.get("available"))

    def observe_with_module(self, package_name: str, window: int = 12) -> dict:
        """Observa as checagens anti-hook do app com o módulo.

        A observação acontece sem instrumentação externa: o app roda
        com o framework de hooking do dispositivo presente e as
        consultas que ele faz às camadas Java são registradas pelo
        módulo. Isso cobre o caso em que a instrumentação externa é
        derrubada pelo RASP antes de as checagens aparecerem.

        Returns:
            Dict com ``detection_methods_found``, ``app_alive_at_end``,
            ``module_ready`` e ``error``.
        """
        manager = self.xposed
        if manager is None:
            return {"observed": False, "detection_methods_found": [], "error": "módulo indisponível"}
        if self._module_observation is not None:
            return self._module_observation

        config = ModuleConfig(
            hook="observe",
            emulator="off",
            target=package_name,
            label="hook-observe",
            hook_targets=self._hook_targets,
        )
        phase = manager.run_phase(config, window=window, interact=True)
        run = phase.get("run") or {}
        observed = [
            f"{item['method']}: {item['detail']}".strip(": ")
            for item in run.get("observed", [])
        ]
        contexts = [
            f"{item['method']}: {item['detail']}".strip(": ")
            for item in run.get("contexts", [])
        ]
        result = {
            "observed": True,
            "detection_methods_found": observed,
            "contexts": contexts,
            "probes": list(run.get("probes") or []),
            "app_alive_at_end": run.get("app_alive_at_end"),
            "module_ready": bool(run.get("module_ready")),
            "effective_config": run.get("effective_config", {}),
            "error": phase.get("error") or run.get("error"),
        }
        self._module_observation = result
        return result

    def attempt_module_bypass(self, package_name: str, window: int = 12) -> dict:
        """Contorna as checagens anti-hook com o módulo do dispositivo.

        Em vez de injetar um agente no processo, o módulo é instalado no
        dispositivo e limitado ao pacote alvo: o app é executado com o
        framework de hooking do próprio sistema — exatamente o ambiente
        que a proteção anti-hook procura detectar.

        Duas fases são executadas:

        1. **Observação**: com o módulo em modo de observação, o app
           consulta os artefatos de framework e o módulo registra quais
           consultas foram feitas.
        2. **Bypass**: com o módulo neutralizando as consultas, o app
           precisa continuar vivo.

        Returns:
            Dict no formato de :meth:`attempt_bypass`, acrescido de
            ``method``, ``observed_checks``, ``neutralized``,
            ``framework_artifacts`` e ``phases``.
        """
        manager = self.xposed
        if manager is None:
            return {
                "success": False,
                "blocked": False,
                "bypass_logs": [],
                "effective_logs": [],
                "app_alive_at_end": None,
                "error": "gerenciador do módulo indisponível",
                "method": "module",
            }

        logs: List[str] = []
        evidence: List[str] = []
        phases: List[dict] = []

        # Fase 1 — observação: quais checagens o app executa.
        observation = self.observe_with_module(package_name, window=window)
        observed: List[str] = list(observation.get("detection_methods_found") or [])
        observation_probes = list(observation.get("probes") or [])
        logs.extend(f"[observe] {item}" for item in observed)
        if observation.get("module_ready") is False:
            logs.append("[observe] módulo não carregado no processo alvo")

        # Fase 2 — bypass: as consultas são neutralizadas.
        bypass_config = ModuleConfig(
            hook="bypass",
            emulator="off",
            target=package_name,
            label="hook-bypass",
            hook_targets=self._hook_targets,
        )
        phase = manager.run_phase(bypass_config, window=window, interact=True)
        phases.append({"phase": "bypass", "ok": phase.get("ok"),
                       "error": phase.get("error")})

        if not phase.get("ok") and not phase.get("run"):
            return {
                "success": False,
                "blocked": False,
                "bypass_logs": logs,
                "effective_logs": [],
                "app_alive_at_end": None,
                "error": phase.get("error") or "fase de bypass do módulo falhou",
                "method": "module",
                "observed_checks": observed,
                "neutralized": [],
                "framework_artifacts": [],
                "phases": phases,
                "steps": phase.get("steps", []),
            }

        run = phase.get("run") or {}
        neutralized = run.get("neutralized", [])
        evidence.extend(
            f"neutralizado: {item['method']} -> {item['detail']}"
            for item in neutralized
        )
        logs.extend(f"[bypass] {item['method']} {item['detail']}".strip()
                    for item in neutralized)
        # Contexto (ex: leitura de artefatos do próprio processo) é
        # registrado para a análise, mas não conta como checagem
        # neutralizada: uso legítimo existe e o veredito não depende dele.
        for item in run.get("contexts", []) or []:
            logs.append(
                f"[contexto] {item['method']} {item['detail']}".strip()
            )

        # Sondas ativas do módulo: confirmam que a camada foi instalada
        # no processo do app (probe-installed) e que os artefatos do
        # framework ficaram ocultos (bypass-verified). Sem elas, um app
        # que não consulta APIs de framework na janela ficava sempre
        # "não exercitado" — mesmo com o módulo ativo no processo.
        probes = list(run.get("probes") or [])
        hook_probes = [
            f"{item.get('method')}: {item.get('detail')}".strip()
            for item in probes
        ]
        hook_installed = any(
            item.get("method") == "probe-installed" for item in probes
        )
        hook_applied = any(
            item.get("method") == "app-lifecycle" for item in probes
        )
        layer_verified = any(
            item.get("method") == "bypass-verified" for item in probes
        )
        layer_incomplete = any(
            item.get("method") == "bypass-incomplete" for item in probes
        )
        for item in hook_probes:
            logs.append(f"[probe] {item}")

        pid = run.get("pid")
        alive: Optional[bool] = run.get("app_alive_at_end")
        if alive is None and pid is not None:
            # Ausência de amostra não é "morto": consulta o estado real.
            try:
                value = self.dm.is_app_alive(pid)
                alive = value if isinstance(value, bool) else None
            except Exception:
                alive = None
        artifacts = manager.framework_artifacts(pid)
        conflicts = manager.scoped_modules_for(package_name)
        if conflicts:
            names = ", ".join(str(item.get("package")) for item in conflicts)
            logs.append(
                f"[bypass] outros módulos ativos no escopo do alvo: {names}"
            )

        death_cause = None
        death_classification = None
        logcat = analyze_logcat(run.get("lines", []), package=package_name, pid=pid)

        # Re-checagem de vida: o run_phase só amostra até o fim da
        # janela, mas reação de RASP costuma ser assíncrona (kill ~15s
        # após o resume). Uma morte logo após a janela invalida a
        # conclusão de "app vivo".
        if alive is True and pid is not None:
            time.sleep(max(0.0, POST_WINDOW_RECHECK_SECONDS))
            try:
                if self.dm.is_app_alive(pid) is False:
                    alive = False
                    logs.append(
                        "[bypass] app encerrou logo após a janela de observação"
                    )
            except Exception:
                logger.debug("Re-checagem de vida do app falhou", exc_info=True)

        if alive is False:
            try:
                death_cause = self.dm.capture_death_cause(pid=pid, package=package_name)
            except Exception:
                logger.debug("Falha ao capturar causa da morte", exc_info=True)
            failure = classify_failure(logcat, self._baseline())
            death_classification = str(failure.get("kind", "unknown"))
            is_rasp = bool(failure.get("is_rasp")) and (
                death_classification != "rasp_agent_terminated"
            )
        else:
            is_rasp = False

        # Evidência real: só uma checagem efetivamente neutralizada
        # sustenta o sucesso. ``observed`` prova que o app consultou o
        # artefato, não que o bypass o enganou. hook_installed/
        # hook_applied/layer_verified são sondas internas do módulo e
        # também não substituem uma neutralização.
        exercised = bool(neutralized)
        evidence_strength = "none"
        if neutralized:
            evidence_strength = "neutralized"
        elif observed:
            evidence_strength = "observed"
        elif hook_applied and layer_verified:
            evidence_strength = "hook_applied"
        elif hook_installed and layer_verified:
            evidence_strength = "hook_installed"
        success: Optional[bool] = False
        blocked = False
        error: Optional[str] = None
        skipped_reason: Optional[str] = None
        verdict_reason: Optional[str] = None
        if alive is True:
            if exercised and not layer_incomplete:
                # O app continuou vivo com o framework de hooking presente
                # e as checagens anti-hook neutralizadas: a proteção não
                # interrompeu a auditoria.
                success = True
                verdict_reason = "checagens anti-hook neutralizadas; app vivo"
            elif exercised and layer_incomplete:
                success = None
                skipped_reason = (
                    "bypass incompleto: houve neutralização, mas artefatos "
                    "do framework ainda estão visíveis no processo"
                )
                logs.append(f"[bypass] {skipped_reason}")
            elif hook_installed or hook_applied or layer_verified:
                success = None
                parts = []
                if hook_applied:
                    parts.append("hook executado no fluxo do app")
                elif hook_installed:
                    parts.append("hook instalado no app")
                if layer_verified:
                    parts.append("artefatos ocultos verificados pelo próprio módulo")
                if layer_incomplete:
                    parts.append("artefatos do framework ainda visíveis")
                if observed:
                    parts.append("consulta do app observada, mas não neutralizada")
                skipped_reason = (
                    "bypass não exercitado: " + "; ".join(parts)
                    + " — nenhuma checagem foi neutralizada na janela"
                )
                logs.append(f"[bypass] {skipped_reason}")
            elif observed:
                success = None
                skipped_reason = (
                    "bypass não exercitado: checagens anti-hook foram apenas "
                    "observadas, sem neutralização"
                )
                logs.append(f"[bypass] {skipped_reason}")
            else:
                success = None
                skipped_reason = (
                    "bypass não exercitado: nenhuma checagem anti-hook "
                    "observada ou neutralizada e nenhuma sonda ativa "
                    "confirmou o hook na janela"
                )
                logs.append(f"[bypass] {skipped_reason}")
        elif alive is None:
            success = None
            skipped_reason = (
                "não foi possível confirmar se o app sobreviveu à fase do módulo"
            )
        elif is_rasp:
            blocked = True
            error = (
                "o app bloqueou o bypass: encerrou com o framework de hooking "
                "ativo (reação do RASP)"
            )
        else:
            error = (
                "o app encerrou durante o bypass com o módulo "
                f"({death_classification})"
            )
            if death_classification in ("unclassified_death", "unknown"):
                # Sem classificação atribuível ao RASP, a morte não é
                # evidência de que a proteção anti-hook resistiu.
                success = None
                skipped_reason = error

        if run.get("error"):
            error = error or str(run["error"])

        result = {
            "success": success,
            "blocked": blocked,
            "bypass_logs": logs,
            "effective_logs": evidence,
            "app_alive_at_end": alive,
            "death_cause": death_cause,
            "death_classification": death_classification,
            "skipped_reason": skipped_reason,
            "verdict_reason": verdict_reason,
            "evidence_strength": evidence_strength,
            "hook_probes": hook_probes,
            "hook_installed": hook_installed,
            "hook_applied": hook_applied,
            "layer_verified": layer_verified,
            "layer_incomplete": layer_incomplete,
            "observation": observation,
            "observation_probes": observation_probes,
            "observed_checks": observed,
            "neutralized": [
                f"{item['method']}: {item['detail']}" for item in neutralized
            ],
            "framework_artifacts": artifacts,
            "other_modules_in_scope": conflicts,
            "module_ready": bool(run.get("module_ready")),
            "effective_config": run.get("effective_config", {}),
            "logcat": logcat,
            "logcat_evidence": format_evidence(logcat),
            "error": error,
            "method": "module",
            "phases": phases,
            "steps": phase.get("steps", []),
        }
        logger.info(
            "Bypass anti-hook (módulo): success=%s neutralizados=%s alive=%s",
            success, len(neutralized), alive,
        )
        return result

    # ------------------------------------------------------------------
    # Consolidação
    # ------------------------------------------------------------------
    def run_all(
        self,
        package_name: str,
        window: int = 12,
        apk_path: Optional[str] = None,
        precomputed_detection: Optional[dict] = None,
        precomputed_bypass: Optional[dict] = None,
        static_profile: Optional[dict] = None,
    ) -> dict:
        """Combina vetores, detecção (estática + dinâmica) e bypass.

        Semântica do veredito:

        - ``protection_detected=True`` e ``bypass_successful=True`` ⇒ o
          app tem proteção anti-hook, mas o bypass venceu (falha de RASP).
        - ``protection_detected=True`` e ``bypass_successful=False`` ⇒ a
          proteção resistiu ao bypass (OK).
        - ``protection_detected=False`` ⇒ o app não possui checagens
          anti-hook observáveis (falha de RASP; ``bypass_successful=None``).

        Um ``error`` no topo do resultado significa que uma fase
        essencial (observação sem proteção estática, ou o próprio
        bypass) não pôde executar — o reporter mapeia isso para ERROR.

        Args:
            package_name: Package name do app alvo.
            window: Janela de observação (segundos) da observação e do bypass.
            apk_path: Caminho opcional de APK local para a análise estática.
            precomputed_detection: Observação combinada pré-calculada.
            precomputed_bypass: Bypass combinado pré-calculado.
            static_profile: Perfil estático do APK (opcional); enriquece
                a detecção por assinaturas com classes/xrefs do ASC.

        Returns:
            Dict com ``protection_detected``, ``bypass_successful``,
            ``hook_frameworks_present``, ``checks`` (por vetor),
            ``static_detection``, ``app_detection``, ``bypass_details``
            e ``timestamp`` (ISO8601).
        """
        checks: Dict[str, dict] = {
            "hook_framework_packages": self.check_hook_framework_packages(),
            "hook_modules_on_device": self.check_hook_modules_on_device(),
        }

        # Framework em runtime: identificação/nome/versão direto do
        # gerenciador do framework (ex: "Vector 2.2") — antes isso só
        # aparecia enterrado nos steps do bypass.
        if self.xposed is not None:
            try:
                fw = self.xposed.detect() or {}
                available = bool(fw.get("available"))
                label = " ".join(
                    str(v) for v in (fw.get("name"), fw.get("version")) if v
                ).strip()
                checks["hook_framework_runtime"] = {
                    "detected": available,
                    "evidence": [label] if (available and label) else [],
                    "details": str(
                        fw.get("details")
                        or (f"Framework de hooking ativo: {label}" if label else "")
                        or "framework não identificado"
                    ),
                    "modules": list(fw.get("modules") or []),
                }
            except Exception as exc:
                checks["hook_framework_runtime"] = {
                    "detected": False,
                    "evidence": [],
                    "details": f"falha ao identificar o framework: {exc}",
                }

        static_view = vector_view(static_profile, "hooking")
        if static_view is not None:
            # O perfil já inclui a varredura de assinaturas + ASC; evita
            # baixar/varrear o APK uma segunda vez.
            static = merge_signature_detection({}, static_view)
            static["details"] = static.get("details") or "análise estática do perfil do APK"
        else:
            static = self.detect_static(package_name, apk_path=apk_path)

        # Métodos do próprio app achados pela análise estática: o
        # módulo os observa diretamente (hook por nome exato), em vez
        # de só vigiar APIs genéricas do Android. É a ponte que torna
        # o bypass via módulo exercitável mesmo sem o app consultar um
        # artefato conhecido de framework — sem depender de sondas
        # internas do módulo como prova (ver attempt_module_bypass).
        self.set_hook_targets(app_owned_targets(static_view))

        # Fase dinâmica: usa a observação combinada quando fornecida;
        # caso contrário, cria um spawn próprio (uso standalone).
        session = None
        pid: Optional[int] = None
        app_detection: dict = {}
        if precomputed_detection is not None:
            app_detection = precomputed_detection
            checks["hook_libraries"] = {
                "detected": False,
                "evidence": [],
                "source": None,
                "details": "enumeração feita na sessão combinada",
                "skipped": True,
            }
        else:
            logcat_mark = get_logcat_mark(self.dm)
            try:
                session = self.dm.spawn_app(package_name, resume=False)
                pid = self.dm.last_spawn_pid or self.dm.get_app_pid(package_name)
            except Exception as exc:
                logger.warning("Spawn para observação anti-hook falhou", exc_info=True)
                app_detection = {
                    "detected": False,
                    "detection_methods_found": [],
                    "strong_signals": [],
                    "weak_signals": [],
                    "app_alive_at_end": True,
                    "error": str(exc),
                }
                checks["hook_libraries"] = self.check_hook_libraries(None, pid=pid)
            else:
                try:
                    app_detection = self.check_hook_detection_in_app(
                        session,
                        on_script_loaded=self.dm.resume_app,
                        window=window,
                        pid=pid,
                        package_name=package_name,
                        logcat_mark=logcat_mark,
                    )
                finally:
                    # App está vivo (ou morreu) — enumera libs de hooking do
                    # processo antes de soltar a sessão. Sessão degradada
                    # (timeout de bridge) pode travar a enumeração.
                    if app_detection.get("session_unsafe"):
                        checks["hook_libraries"] = {
                            "detected": False,
                            "evidence": [],
                            "source": None,
                            "details": "enumeração pulada: sessão Frida degradada",
                            "skipped": True,
                        }
                    else:
                        checks["hook_libraries"] = self.check_hook_libraries(session, pid=pid)
                    safe_detach(session)

        protection_detected = bool(static.get("static_detected")) or bool(
            app_detection.get("detected")
        )

        # Observação adicional via módulo: as checagens em Java do app
        # continuam observáveis quando a instrumentação externa é
        # derrubada pelo RASP antes de as checagens aparecerem.
        module_detection: Optional[dict] = None
        if not protection_detected and self.module_available():
            module_detection = self.observe_with_module(package_name, window=window)
            module_signals = module_detection.get("detection_methods_found") or []
            if module_signals:
                protection_detected = True
                app_detection = dict(app_detection or {})
                app_detection["detected"] = True
                app_detection.setdefault("strong_signals", [])
                app_detection["strong_signals"] = list(
                    app_detection["strong_signals"]
                ) + [f"module_observe: {item}" for item in module_signals]
                app_detection["module_detection"] = module_detection
                logger.info(
                    "Anti-Hooking: módulo observou %d checagens anti-hook",
                    len(module_signals),
                )

        phase_errors: List[str] = []
        if app_detection.get("error") and not protection_detected:
            # Sem sinal estático e sem observação: não dá para afirmar
            # ausência de proteção — o check não pôde concluir.
            phase_errors.append(str(app_detection["error"]))

        bypass_details: Optional[dict] = None
        bypass_successful: Optional[bool] = None
        bypass_skipped_reason: Optional[str] = None
        bypass_verdict_reason: Optional[str] = None
        bypass_method = "frida"
        if self.mode == "detect":
            bypass_skipped_reason = "modo detect: bypass não executado"
        elif self.no_java:
            bypass_skipped_reason = "--no-java: hooks Java necessários ao bypass"
        elif protection_detected:
            if precomputed_bypass is not None:
                bypass_details = precomputed_bypass
                bypass_method = str(precomputed_bypass.get("method") or "frida")
            elif self.module_available():
                bypass_method = "module"
                bypass_details = self.attempt_module_bypass(package_name, window=window)
            else:
                bypass_details = self.attempt_bypass(package_name, window=window)
            if bypass_details.get("blocked"):
                # O app bloqueou o bypass: a proteção resistiu. Isso é uma
                # conclusão sobre a proteção, não uma etapa que não rodou.
                bypass_successful = False
                bypass_verdict_reason = str(
                    bypass_details.get("error") or "o app bloqueou o bypass"
                )
            elif bypass_details.get("error"):
                # A proteção foi detectada, mas o bypass não pôde ser
                # avaliado. Isso é uma etapa que não rodou, não uma
                # conclusão sobre a proteção: o veredito da detecção
                # continua válido.
                bypass_skipped_reason = f"bypass: {bypass_details['error']}"
            elif bypass_details.get("success") is None:
                # Bypass não exercitado: nenhuma checagem anti-hook
                # observada/neutralizada durante a janela — inconclusivo,
                # não derrota da proteção.
                bypass_skipped_reason = str(
                    bypass_details.get("skipped_reason")
                    or "bypass não exercitado: sem evidência durante a janela"
                )
            else:
                bypass_successful = bool(bypass_details.get("success"))
                bypass_verdict_reason = str(
                    bypass_details.get("verdict_reason")
                    or bypass_details.get("error")
                    or ""
                ) or None
        else:
            bypass_skipped_reason = "sem proteção anti-hooking identificada"

        # A observação usada pelo bypass de módulo também é útil no
        # topo do resultado (antes ela só existia quando não havia
        # nenhuma evidência estática).
        if module_detection is None and bypass_details:
            observation = bypass_details.get("observation")
            if isinstance(observation, dict):
                module_detection = observation

        result: dict = {
            "protection_detected": protection_detected,
            "bypass_successful": bypass_successful,
            "bypass_method": bypass_method,
            "module_detection": module_detection,
            "hook_frameworks_present": any(
                c.get("detected") for c in checks.values()
            ),
            "checks": checks,
            "static_detection": static,
            "static_analysis": (
                {
                    "engine": static_view.get("engine"),
                    "version": static_view.get("version"),
                    "vector": "hooking",
                    "present": bool(static_view.get("effective", static_view.get("present"))),
                    "confidence": static_view.get("confidence"),
                    "owners": static_view.get("owners") or {},
                    "app_evidence": bool(static_view.get("app_evidence")),
                    "coverage": static_view.get("coverage"),
                }
                if static_view is not None
                else None
            ),
            "app_detection": app_detection,
            "bypass_details": bypass_details,
            "bypass_skipped_reason": bypass_skipped_reason,
            "verdict_reason": bypass_verdict_reason,
            "timestamp": _now_iso(),
        }
        if phase_errors:
            result["error"] = "; ".join(phase_errors)

        logger.info(
            "Anti-Hooking: protection_detected=%s bypass_successful=%s frameworks=%s",
            protection_detected, bypass_successful, result["hook_frameworks_present"],
        )
        return result
