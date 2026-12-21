"""RASPilot — Verificação Anti-Frida.

Verifica (a) a presença do Frida no dispositivo (processos, portas,
bibliotecas e threads do frida-server/gadget) e (b) se o app alvo
implementa mecanismos de detecção de Frida em runtime. O veredito
``vulnerable`` indica se o app **falhou** em bloquear o Frida.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Dict, List, Optional

from checks.static import vector_view
from checks.stealth import (
    ANTI_FRIDA_BYPASS_SCRIPT,
    load_stealth,
    unload_stealth,
)
from device_manager import frida_port_replacements
from logcat_analyzer import (
    analyze_since,
    classify_failure,
    format_detection_signals,
    format_evidence,
)
from script_loader import (
    enumerate_module_names,
    load_script,
    load_script_file,
    safe_detach,
    safe_unload,
)

if TYPE_CHECKING:  # evita import circular em tempo de importação
    from device_manager import DeviceManager

logger = logging.getLogger("raspilot.checks.anti_frida")

# Intervalo entre as consultas feitas durante a janela de observacao.
# Exposto como constante para que os testes nao dependam de esperar
# tempo real.
OBSERVATION_POLL_INTERVAL = 1.0


# Portas padrão do frida-server (27042 principal, 27043 session).
FRIDA_PORTS = (27042, 27043)

# Portas em hex como aparecem em /proc/net/tcp (uppercase, big-endian).
FRIDA_PORTS_HEX = ("69A2", "69A3")

# Rastreio de quem mata o processo (mesmo script do anti-hooking/SSL).
KILL_TRACE_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "kill_trace.js"
)

# Nomes de threads típicas do Frida/GumJS.
FRIDA_THREAD_NAMES = ("gum-js-loop", "pool-frida", "frida-agent")

# "gmain" é o loop principal do GLib: qualquer app que use uma
# biblioteca GLib tem uma thread com esse nome. Só vale como
# corroboração quando há outra thread de assinatura Frida no processo.
FRIDA_THREAD_WEAK_NAMES = ("gmain",)

# Sondas genéricas que não provam reação do app: abrir /proc/self/fd ou
# chamar dl_iterate_phdr sem uma comparação/artefato é uso comum. Ficam
# fora do veredito para não transformar qualquer varredura em detecção.
FRIDA_WEAK_METHODS = (
    "native_fd_symlink_scan",
    "native_dl_iterate_phdr",
    "native_dir_scan",
    # TracerPid é sinal anti-debug (outro vetor), não anti-Frida.
    "native_read_tracerpid",
    "native_pread_tracerpid",
)

# Strings que um app anti-frida costuma procurar.
FRIDA_KEYWORDS = ("frida", "gum-js-loop", "gadget", "libfrida")

# Categorias de logcat que são evidência DESTE vetor. TLS e debug são
# reações de outros vetores (pinning e anti-debug) e não podem sustentar
# um veredito de detecção de Frida por si sós.
FRIDA_LOG_CATEGORIES = ("frida",)

# Espera após o teardown para capturar kills assíncronos de RASP (o alvo
# costuma encerrar alguns segundos depois da injeção/remoção dos hooks).
# RASP real costuma reagir de forma assíncrona; 3s era curto e deixava
# kills tardios passarem como "app vivo". O valor é pequeno o suficiente
# para não alongar a auditoria e é usado também pelo anti-hooking e pelo
# fluxo combinado.
POST_WINDOW_RECHECK_SECONDS = 4.0

# A fase Java "boot" (classes do boot class loader: Class.forName, File,
# Runtime, ClassLoader) é tentada antes do resume com timeout curto. Se a
# bridge/runtime ainda não estiver pronta, o fluxo cai na fase Java normal
# pós-resume — o fallback nunca deixa o spawn suspenso nem estoura o
# start timeout do ActivityManager.
PRE_RESUME_JAVA_TIMEOUT = 3.0


def _logcat_frida_signals(logcat: dict, limit: int = 4) -> List[str]:
    """Sinais de logcat específicos do vetor anti-Frida."""
    if not isinstance(logcat, dict):
        return []
    return format_detection_signals(logcat, FRIDA_LOG_CATEGORIES, limit=limit)


def _is_actual_kill(message: str) -> bool:
    """Distingue um kill real de mensagem de ciclo de vida do kill_trace.

    O ``kill_trace.js`` emite um evento próprio ao carregar. Só um kill
    com pilha/chamada (``... <- ...``) é evidência de auto-destruição.
    """
    text = str(message or "")
    return "<-" in text or "backtrace" in text.lower()


def _contains_token(
    text: str, term: str, ignore: Optional[str] = None
) -> bool:
    """Indica se ``term`` aparece em ``text`` como token isolado.

    O casamento é por fronteira: o caractere anterior e o posterior
    precisam ser não alfanuméricos. Sem isso, o nome do pacote de um app
    que contém o termo (ex: "fridaplayer") casaria e viraria "detecção"
    do próprio app.

    Args:
        text: Texto já em minúsculas.
        term: Termo procurado, em minúsculas.
        ignore: Trecho removido antes da busca (o package name do alvo).
            Remove a ocorrência do próprio app mesmo quando o termo está
            isolado no path (ex: ``/data/app/com.example.frida-1``).

    Returns:
        True se o termo aparecer isolado no texto.
    """
    if not term:
        return False
    if ignore:
        text = text.replace(str(ignore).lower(), "")
    start = 0
    while True:
        idx = text.find(term, start)
        if idx == -1:
            return False
        before = text[idx - 1] if idx > 0 else ""
        after = text[idx + len(term)] if idx + len(term) < len(text) else ""
        if not (before.isalnum() or after.isalnum()):
            return True
        start = idx + 1

# Script de OBSERVAÇÃO (não bypass): registra chamadas de detecção do app
# (File.exists em paths Frida, Runtime.exec com 'frida', strstr/strcmp em
# libc procurando 'frida') e as envia ao host via send().
DETECTION_SCRIPT = """
'use strict';

// Quando true, apenas os hooks Java são instalados (segunda fase, após o
// resume). Quando false, apenas os hooks nativos (primeira fase, sem
// bridge Java, rápida o suficiente para não estourar o start timeout).
var RASPILOT_JAVA_ONLY = (typeof __RASPILOT_JAVA_ONLY__ !== 'undefined')
    ? __RASPILOT_JAVA_ONLY__
    : false;

var detections = [];

function reportDetection(method, detail) {
    detections.push(method + ': ' + detail);
    send({ type: 'frida-detection', method: method, detail: detail });
}

// Falha de instalação de um hook de observação (diagnóstico — não conta
// como detecção pelo app).
function reportHookError(msg) {
    send({ type: 'frida-detection-error', message: msg });
}

// Artefatos de instrumentação reconhecidos por nome.
//
// A comparação é feita por TOKEN (termo isolado por caracteres não
// alfanuméricos), e não por substring solta: o nome do pacote de um app
// pode conter o termo sem que o app esteja detectando o Frida — sem a
// fronteira, todo acesso do app a um arquivo próprio viraria
// "detecção".
var FRIDA_TOKENS = [
    'frida', 'libfrida', 'frida-agent', 'fridaagent', 'frida-gadget',
    'fridagadget', 'frida-server', 'gum-js', 'gum-js-loop', 'linjector',
    're.frida.server'
];

// Nome do próprio app sob auditoria. Um path do pacote alvo que contém
// "frida" (ex: /data/app/com.example.frida-1/...) não é detecção.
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

function looksLikeFrida(str) {
    try {
        if (str === null || str === undefined) { return false; }
        var lower = withoutTargetPackage(('' + str).toLowerCase());
        for (var i = 0; i < FRIDA_TOKENS.length; i++) {
            if (containsToken(lower, FRIDA_TOKENS[i])) { return true; }
        }
        return false;
    } catch (e) { return false; }
}

// Um byte é fronteira de token quando não é alfanumérico.
function isTokenByte(c) {
    if (c === 0) { return true; }
    var lower = (c >= 65 && c <= 90) ? (c + 32) : c;
    return !((lower >= 97 && lower <= 122) || (lower >= 48 && lower <= 57));
}

// Procura os tokens de instrumentação direto nos bytes do buffer.
//
// Montar a string caractere a caractere trava o app em função muito
// chamada: o custo quadrático da concatenação é o problema, e é
// exatamente o que o gancho de memcmp evita.
function bytesContainFrida(buffer) {
    if (buffer === null || buffer === undefined) { return false; }
    var bytes = new Uint8Array(buffer);
    var lower = [];
    for (var i = 0; i < bytes.length; i++) {
        var c = bytes[i];
        lower[i] = (c >= 65 && c <= 90) ? (c + 32) : c;
    }
    for (var k = 0; k < FRIDA_TOKENS.length; k++) {
        var needle = FRIDA_TOKENS[k];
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
// Native — sondas de /proc, leituras posicionais e artefatos por fd
// ----------------------------------------------------------------------
//
// As sondas abaixo cobrem as técnicas que não procuram a string "frida"
// diretamente: comparação entre caminhos de leitura de /proc, enumeração
// de fds/map_files, readlink de artefatos, scan de diretórios de
// instalação, Netlink SOCK_DIAG e leitura posicional (pread/FileChannel).
//
// O estado é compartilhado entre os hooks e sempre indexado por fd/arquivo
// do PRÓPRIO processo. Nenhum path do app é tratado como artefato: o
// package name é removido antes do casamento.

// Marcadores que só aparecem em alvos de readlink/fd (memfd e loaders).
var FD_MARKERS = ['memfd', 'libloader64_v8', 'libloader32_v7', 'lloader'];

function looksLikeFdArtifact(str) {
    try {
        if (str === null || str === undefined) { return false; }
        var lower = withoutTargetPackage(('' + str).toLowerCase());
        if (looksLikeFrida(lower)) { return true; }
        for (var i = 0; i < FD_MARKERS.length; i++) {
            if (containsToken(lower, FD_MARKERS[i])) { return true; }
        }
    } catch (e) { /* best-effort */ }
    return false;
}

function isOwnProcPath(path, suffix) {
    try {
        var p = '' + path;
        if (p === '/proc/self/' + suffix) { return true; }
        return p === '/proc/' + Process.id + '/' + suffix;
    } catch (e) { return false; }
}

// Classifica o path de /proc/self (ou do próprio pid) que o app consulta.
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

var MAPS_FDS = {};
var STATUS_FDS = {};
var MAPS_FPS = {};
var STATUS_FPS = {};
var SENSITIVE_DIR_FDS = {};
var MAPS_STREAM = { seen: false, marker: false };
var MAPS_POSITIONAL = { seen: false, marker: false };
var MAPS_READ_SEEN = false;
var DUAL_READ_REPORTED = false;
var MAPS_CONTENT_REPORTED = false;
var REPORTED_PATHS = {};

function reportOnce(key, method, detail) {
    if (REPORTED_PATHS[key]) { return; }
    REPORTED_PATHS[key] = true;
    reportDetection(method, detail);
}

function trackProcFd(path, fd) {
    try {
        if (fd < 0) { return; }
        var kind = procPathKind(path);
        if (kind === 'maps') { MAPS_FDS[fd] = true; }
        else if (kind === 'status') { STATUS_FDS[fd] = true; }
        else if (kind === 'module_dir' || kind === 'tmp_dir') {
            SENSITIVE_DIR_FDS[fd] = kind;
        } else if (kind === 'fdscan') {
            reportOnce('fd-open:' + path, 'native_fd_symlink_scan',
                'abriu ' + path);
        }
    } catch (e) { /* best-effort */ }
}

function trackProcFp(path, fp) {
    try {
        if (path === null || path === undefined) { return; }
        var kind = procPathKind(path);
        var key = '' + fp;
        if (kind === 'maps') { MAPS_FPS[key] = true; }
        else if (kind === 'status') { STATUS_FPS[key] = true; }
        else if (kind === 'module_dir' || kind === 'tmp_dir') {
            reportOnce('dir-fopen:' + path, 'native_dir_scan', 'abriu ' + path);
        }
    } catch (e) { /* best-effort */ }
}

function bufferHasFridaSample(buffer, size) {
    try {
        if (buffer === null || buffer === undefined || size <= 0) { return false; }
        var length = Math.min(size, 8192);
        return bytesContainFrida(buffer.readByteArray(length));
    } catch (e) { return false; }
}

// Procura uma região executável anônima/legível-escrita-executável no
// conteúdo real do maps. Só é reportada junto de um artefato observado na
// mesma amostra: JIT legítimo também cria regiões RWX, então a região
// sozinha é ambígua.
function hasRwxAnonymousRegion(text) {
    try {
        var lines = ('' + text).split('\\n');
        for (var i = 0; i < lines.length; i++) {
            var parts = lines[i].split(/\\s+/);
            if (parts.length < 2) { continue; }
            var perms = parts[1];
            if (perms.indexOf('x') === -1) { continue; }
            var path = parts.length >= 6 ? parts.slice(5).join(' ') : '';
            if (path === '' || path.charAt(0) === '[') { return true; }
        }
    } catch (e) { /* best-effort */ }
    return false;
}

function recordMapsSample(channel, buffer, size) {
    var state = channel === 'stream' ? MAPS_STREAM : MAPS_POSITIONAL;
    var marker = bufferHasFridaSample(buffer, size);
    state.seen = true;
    state.marker = state.marker || marker;
    state.ranges = state.ranges || {};
    var text = '';
    try { text = buffer.readUtf8String(Math.min(size, 8192)) || ''; }
    catch (e) { text = ''; }
    try {
        var ranges = text.match(/[0-9a-f]+-[0-9a-f]+/g) || [];
        for (var ri = 0; ri < ranges.length; ri++) {
            state.ranges[ranges[ri]] = true;
        }
    } catch (e) { /* best-effort */ }
    MAPS_READ_SEEN = true;

    if (marker && !MAPS_CONTENT_REPORTED) {
        MAPS_CONTENT_REPORTED = true;
        reportDetection('native_maps_content',
            'conteúdo de /proc/self/maps contém artefato de instrumentação');
        if (hasRwxAnonymousRegion(text)) {
            reportDetection('native_rwx_anonymous_map',
                'região executável anônima/RWX vista junto de artefato no maps');
        }
    }

    var commonRange = false;
    if (MAPS_STREAM.seen && MAPS_POSITIONAL.seen) {
        for (var key in MAPS_STREAM.ranges) {
            if (MAPS_POSITIONAL.ranges[key]) {
                commonRange = true;
                break;
            }
        }
    }
    if (!DUAL_READ_REPORTED && commonRange &&
            MAPS_STREAM.marker !== MAPS_POSITIONAL.marker) {
        DUAL_READ_REPORTED = true;
        reportDetection('native_dual_read_maps',
            'leitura por read/fgets=' +
            (MAPS_STREAM.marker ? 'com artefato' : 'sem artefato') +
            ' e pread/FileChannel=' +
            (MAPS_POSITIONAL.marker ? 'com artefato' : 'sem artefato') +
            ' divergem na mesma faixa (filtro em apenas um caminho)');
    }
}

function recordStatusSample(channel, buffer, size) {
    try {
        if (buffer === null || buffer === undefined || size <= 0) { return; }
        var text = buffer.readUtf8String(Math.min(size, 4096)) || '';
        var match = /TracerPid:\\s*([0-9]+)/.exec(text);
        if (match !== null && parseInt(match[1], 10) > 0) {
            reportDetection(
                channel === 'positional'
                    ? 'native_pread_tracerpid'
                    : 'native_read_tracerpid',
                'TracerPid=' + match[1] + ' via ' + channel
            );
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
            reportOnce('readlink:' + path, 'native_fd_symlink_scan',
                path + (target ? ' -> ' + target : ''));
        }
        if (target && looksLikeFdArtifact(target)) {
            reportOnce('readlink-artifact:' + target,
                'native_fd_symlink_artifact', target);
        }
    } catch (e) { /* best-effort */ }
}

function noteSensitiveDirFd(fd, label) {
    try {
        var kind = SENSITIVE_DIR_FDS[fd];
        if (kind === undefined) { return; }
        reportOnce('getdents:' + kind + ':' + label, 'native_dir_scan',
            'getdents64 em ' + (kind === 'module_dir'
                ? '/data/adb/modules ou /data/adb/lspd'
                : '/data/local/tmp'));
    } catch (e) { /* best-effort */ }
}

// Native: strstr/strcmp em libc buscando 'frida' (técnica clássica).
//
// A atribuição do chamador é obrigatória: o motor do próprio agente
// compara strings internas ('/frida/runtime/core.js') dezenas de
// milhares de vezes por segundo, e sem filtrar a origem o runtime da
// ferramenta virava "app detectou Frida". Só conta a chamada que
// partiu de código do próprio app (ver raspilotCallerIsAppCode).
if (!RASPILOT_JAVA_ONLY) {
['strstr', 'strcmp'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    var a = args[0].readCString();
                    var b = args[1].readCString();
                    if (name === 'strstr') {
                        // (haystack, needle): o termo procurado é o
                        // segundo argumento.
                        if (looksLikeFrida(b) && raspilotCallerIsAppCode(this)) {
                            reportDetection('native_' + name, 'needle=' + b);
                        }
                    } else if (looksLikeFrida(a) || looksLikeFrida(b)) {
                        // O lado que contém o termo é o needle real.
                        if (raspilotCallerIsAppCode(this)) {
                            var hit = looksLikeFrida(a) ? a : b;
                            reportDetection('native_' + name, 'needle=' + hit);
                        }
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

// Native: connect() para portas Frida — anti-frida por "port scan"
// local, técnica comum que não usa strings 'frida'. Inclui as portas
// clássicas e a porta stealth configurada no host.
var RASPILOT_FRIDA_PORT = __RASPILOT_FRIDA_PORT__;
var FRIDA_SCAN_PORTS = [27042, 27043, RASPILOT_FRIDA_PORT];

try {
    var connectPtr = raspilotFindExport('libc.so', 'connect');
    if (connectPtr !== null) {
        Interceptor.attach(connectPtr, {
            onEnter: function (args) {
                try {
                    var sa = args[1];
                    var family = sa.readU16();
                    // AF_INET (2) e AF_INET6 (10).
                    if (family === 2 || family === 10) {
                        var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
                        if (FRIDA_SCAN_PORTS.indexOf(port) !== -1) {
                            reportDetection('native_connect', 'porta ' + port);
                        }
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de connect falhou: ' + e); }

// Native: open/openat de paths contendo 'frida' e rastreio dos fds de
// /proc que as sondas de conteúdo precisam seguir (maps/status/dirs).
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
                    if (looksLikeFrida(this._path)) {
                        reportDetection('native_' + name, this._path);
                    }
                } catch (e) { /* best-effort */ }
            },
            onLeave: function (retval) {
                try { trackProcFd(this._path, retval.toInt32()); }
                catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

// fopen/fopen64: o app pode ler /proc/self/maps com fgets em vez de
// read — o caminho de fluxo só é comparável ao pread se o FILE* for
// rastreado.
['fopen', 'fopen64'].forEach(function (name) {
    try {
        var addr = raspilotFindExport('libc.so', name);
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._path = '';
                try {
                    this._path = args[0].readCString();
                    if (looksLikeFrida(this._path)) {
                        reportDetection('native_' + name, this._path);
                    }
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
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    // faccessat/faccessat2 recebem (dirfd, path, ...): o
                    // caminho é o segundo argumento, não o primeiro.
                    var path = args[name === 'faccessat' || name === 'faccessat2' ? 1 : 0].readCString();
                    if (looksLikeFrida(path)) {
                        reportDetection('native_' + name, path);
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { reportHookError('instalação de ' + name + ' falhou: ' + e); }
});

// Native: leitura de maps/status. O app pode usar read/fgets (fluxo) ou
// pread/pread64 (FileChannel/RandomAccessFile). O conteúdo é inspecionado
// apenas para os fds do próprio processo previamente rastreados, então o
// custo fora desse caso é uma consulta de tabela.
try {
    var readAddr = raspilotFindExport('libc.so', 'read');
    if (readAddr !== null) {
        Interceptor.attach(readAddr, {
            onEnter: function (args) {
                this._fd = args[0].toInt32();
                this._buf = args[1];
                this._maps = MAPS_FDS[this._fd] === true;
                this._status = STATUS_FDS[this._fd] === true;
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
                this._maps = MAPS_FDS[this._fd] === true;
                this._status = STATUS_FDS[this._fd] === true;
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
                this._maps = MAPS_FPS[key] === true;
                this._status = STATUS_FPS[key] === true;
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

// Native: enumeração de diretórios de instalação de hooking/root. O
// getdents64 não carrega o path, então o fd vem do open/openat rastreado.
try {
    var getdentsAddr = raspilotFindExport('libc.so', 'getdents64');
    if (getdentsAddr !== null) {
        Interceptor.attach(getdentsAddr, {
            onEnter: function (args) { this._fd = args[0].toInt32(); },
            onLeave: function (retval) {
                if (retval.toInt32() > 0) { noteSensitiveDirFd(this._fd, 'fd'); }
            }
        });
    }
} catch (e) { reportHookError('instalação de getdents64 falhou: ' + e); }

try {
    var opendirAddr = raspilotFindExport('libc.so', 'opendir');
    if (opendirAddr !== null) {
        Interceptor.attach(opendirAddr, {
            onEnter: function (args) {
                try {
                    var path = args[0].readCString();
                    var kind = procPathKind(path);
                    if (kind === 'module_dir' || kind === 'tmp_dir') {
                        reportOnce('opendir:' + path, 'native_dir_scan',
                            'opendir em ' + path);
                    } else if (kind === 'fdscan') {
                        reportOnce('opendir-fd:' + path,
                            'native_fd_symlink_scan', 'opendir em ' + path);
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de opendir falhou: ' + e); }

// Native: readlink/readlinkat de /proc/self/fd e /proc/self/map_files.
// O alvo é inspecionado por memfd/loader/agente: um app que faz isso está
// procurando artefatos de instrumentação, não lendo um fd comum.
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

// Native: dl_iterate_phdr. Sozinho tem uso legítimo; quando o app já leu
// /proc/self/maps, o par é a comparação clássica entre a lista de módulos
// do linker e o maps (um hook que só filtra um dos dois aparece aqui).
try {
    var dlAddr = raspilotFindExport('libc.so', 'dl_iterate_phdr');
    if (dlAddr === null) {
        dlAddr = raspilotFindExport('libdl.so', 'dl_iterate_phdr');
    }
    if (dlAddr !== null) {
        Interceptor.attach(dlAddr, {
            onEnter: function (args) {
                try {
                    if (MAPS_READ_SEEN) {
                        reportOnce('dl-crosscheck', 'native_dl_iterate_phdr_maps_crosscheck',
                            'dl_iterate_phdr após leitura de /proc/self/maps');
                    } else {
                        reportOnce('dl-only', 'native_dl_iterate_phdr',
                            'dl_iterate_phdr sem leitura de maps observada');
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de dl_iterate_phdr falhou: ' + e); }

// Native: socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG) — caminho usado
// por port-scans de rede local que não passam por connect(). É específico
// o bastante: NETLINK_ROUTE/ROUTE não é confundido com SOCK_DIAG.
try {
    var socketAddr = raspilotFindExport('libc.so', 'socket');
    if (socketAddr !== null) {
        Interceptor.attach(socketAddr, {
            onEnter: function (args) {
                try {
                    var domain = args[0].toInt32();
                    var type = args[1].toInt32() & 0xff;
                    var protocol = args[2].toInt32();
                    if (domain === 16 && type === 3 && protocol === 4) {
                        reportDetection('native_netlink_sock_diag',
                            'socket NETLINK_SOCK_DIAG (port scan local)');
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de socket falhou: ' + e); }


// de um artefato de instrumentação. É uma técnica comum justamente
// por não deixar string literal no binário.
//
// O limite de tamanho mantém o custo baixo: comparação de blocos
// inteiros é o caso comum, e não é neles que mora o nome de um
// artefato.
try {
    var memcmpAddr = raspilotFindExport('libc.so', 'memcmp');
    if (memcmpAddr !== null) {
        Interceptor.attach(memcmpAddr, {
            onEnter: function (args) {
                try {
                    var n = args[2].toInt32();
                    if (n > 0 && n <= 64) {
                        if (bytesContainFrida(args[0].readByteArray(n)) ||
                                bytesContainFrida(args[1].readByteArray(n))) {
                            // Buffers com marcador podem ser do próprio
                            // motor do agente (strings internas): só
                            // contam quando a chamada partiu do app.
                            if (raspilotCallerIsAppCode(this)) {
                                reportDetection('native_memcmp',
                                    'buffer contém nome de artefato de instrumentação');
                            }
                        }
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    }
} catch (e) { reportHookError('instalação de memcmp falhou: ' + e); }
}

// Guarda a implementação anterior de um método antes de substituí-la.
//
// O anti-Frida e o anti-hooking são carregados no mesmo processo pela
// observação combinada. Sem encadear, o segundo script sobrescreve o
// ``implementation`` do primeiro e uma das camadas deixa de observar
// (File.exists e Runtime.exec são os casos clássicos).
function previousImplementation(target) {
    try {
        return target.implementation || null;
    } catch (e) {
        return null;
    }
}

function installJavaHooks() {
    try {
        var File = Java.use('java.io.File');
        var prevExists = previousImplementation(File.exists);
        File.exists.implementation = function () {
            var path = '' + this.getAbsolutePath();
            if (looksLikeFrida(path)) {
                reportDetection('File.exists', path);
            }
            if (prevExists) { return prevExists.call(this); }
            return this.exists();
        };
    } catch (e) { /* Java indisponível */ }

    try {
        var Runtime = Java.use('java.lang.Runtime');
        var execString = Runtime.exec.overload('java.lang.String');
        var execArray = Runtime.exec.overload('[Ljava.lang.String;');
        var prevExecString = previousImplementation(execString);
        var prevExecArray = previousImplementation(execArray);
        execString.implementation = function (cmd) {
            if (looksLikeFrida(cmd)) {
                reportDetection('Runtime.exec', '' + cmd);
            }
            if (prevExecString) { return prevExecString.call(this, cmd); }
            return this.exec(cmd);
        };
        execArray.implementation = function (cmdArr) {
            var joined = '';
            try { joined = cmdArr.join(' '); } catch (e) { joined = '' + cmdArr; }
            if (looksLikeFrida(joined)) {
                reportDetection('Runtime.exec[]', joined);
            }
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
            if (looksLikeFrida(joined)) {
                reportDetection('ProcessBuilder.start', joined);
            }
            if (prevStart) { return prevStart.call(this); }
            return this.start();
        };
    } catch (e) { /* Java indisponível */ }

    // File.list/listFiles — enumeração Java de /data/adb/modules,
    // /data/local/tmp e /data/adb/lspd, ou de qualquer diretório em que
    // apareça o nome de um artefato. A lista original é preservada: a
    // observação nunca altera o que o app enxerga.
    try {
        var FileList = Java.use('java.io.File');
        var prevList = previousImplementation(FileList.list.overload());
        FileList.list.overload().implementation = function () {
            var out = prevList ? prevList.call(this) : this.list();
            try {
                var path = '' + this.getAbsolutePath();
                var kind = procPathKind(path);
                if (kind === 'module_dir' || kind === 'tmp_dir') {
                    reportDetection('File.list', path);
                }
                if (out !== null && out !== undefined) {
                    for (var i = 0; i < out.length; i++) {
                        var entry = '' + out[i];
                        if (looksLikeFrida(entry)) {
                            reportDetection('File.list_marker', path + '/' + entry);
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
                var kind = procPathKind(path);
                if (kind === 'module_dir' || kind === 'tmp_dir') {
                    reportDetection('File.listFiles', path);
                }
                if (out !== null && out !== undefined) {
                    for (var i = 0; i < out.length; i++) {
                        var name = '' + out[i].getName();
                        if (looksLikeFrida(name)) {
                            reportDetection('File.listFiles_marker', path + '/' + name);
                        }
                    }
                }
            } catch (e) { /* best-effort */ }
            return out;
        };
    } catch (e) { /* Java indisponível */ }

    // Os.listdir: equivalente de baixo nível usado por alguns SDKs.
    try {
        var Os = Java.use('android.system.Os');
        var listdir = Os.listdir.overload('java.lang.String');
        var prevListdir = previousImplementation(listdir);
        listdir.implementation = function (path) {
            var out = prevListdir ? prevListdir.call(this, path) : this.listdir(path);
            try {
                var kind = procPathKind(path);
                if (kind === 'module_dir' || kind === 'tmp_dir') {
                    reportDetection('Os.listdir', '' + path);
                }
                if (out !== null && out !== undefined) {
                    for (var i = 0; i < out.length; i++) {
                        if (looksLikeFrida('' + out[i])) {
                            reportDetection('Os.listdir_marker',
                                '' + path + '/' + out[i]);
                        }
                    }
                }
            } catch (e) { /* best-effort */ }
            return out;
        };
    } catch (e) { /* Os.listdir indisponível */ }

    // Class.forName/ClassLoader.loadClass — o app procura classes do Frida
    // pelo nome. A sobrecarga de um argumento de Class.forName não é
    // substituída (ART perderia o caller); a de três argumentos cobre a
    // delegação e o ClassLoader cobre a variante usada por packers.
    try {
        var ClassCl = Java.use('java.lang.Class');
        var forName3 = ClassCl.forName.overload(
            'java.lang.String', 'boolean', 'java.lang.ClassLoader'
        );
        var prevForName3 = previousImplementation(forName3);
        forName3.implementation = function (name, initialize, loader) {
            try {
                if (looksLikeFrida(name)) {
                    reportDetection('Class.forName', '' + name);
                }
            } catch (e) { /* best-effort */ }
            if (prevForName3) { return prevForName3.call(this, name, initialize, loader); }
            return forName3.call(this, name, initialize, loader);
        };
    } catch (e) { /* Java indisponível */ }

    try {
        var ClassLoader = Java.use('java.lang.ClassLoader');
        var loadClass = ClassLoader.loadClass.overload('java.lang.String');
        var prevLoadClass = previousImplementation(loadClass);
        loadClass.implementation = function (name) {
            try {
                if (looksLikeFrida(name)) {
                    reportDetection('ClassLoader.loadClass', '' + name);
                }
            } catch (e) { /* best-effort */ }
            if (prevLoadClass) { return prevLoadClass.call(this, name); }
            return loadClass.call(this, name);
        };
    } catch (e) { /* Java indisponível */ }
}
// que o agente limite o tempo de carga do script.
// Na fase nativa a bridge Java não existe, então os hooks Java ficam
// de fora.
if (RASPILOT_JAVA_ONLY) {
    if (typeof raspilotDeferJava === 'function') {
        raspilotDeferJava(installJavaHooks, 'anti-frida-detect');
    } else if (typeof raspilotPerformJava === 'function') {
        raspilotPerformJava(installJavaHooks);
    } else if (typeof Java !== 'undefined' && Java.available) {
        Java.perform(installJavaHooks);
    }
}

// Relata o snapshot final para o host quando solicitado.
rpc.exports = {
    getdetections: function () { return detections; }
};
"""


def _now_iso() -> str:
    """Retorna o timestamp atual em ISO8601 (UTC).

    Returns:
        Ex: ``'2026-10-14T18:00:00+00:00'``.
    """
    return datetime.now(timezone.utc).isoformat()


class AntiFridaCheck:
    """Verifica presença de Frida e detecção de Frida pelo app alvo."""

    def __init__(
        self, dm: "DeviceManager", mode: str = "bypass", no_java: bool = False
    ) -> None:
        """Inicializa o check com o gerenciador de dispositivo.

        Args:
            dm: Instância conectada de ``DeviceManager``.
            mode: ``detect``, ``bypass`` ou ``stealth``.
            no_java: Se True, não tenta carregar hooks Java.
        """
        self.dm = dm
        self.mode = mode
        self.no_java = no_java

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _frida_port(self) -> int:
        """Retorna a porta real do frida-server configurada no host."""
        value = getattr(self.dm, "frida_port", None)
        return int(value) if isinstance(value, int) else 27999

    def _frida_ports(self) -> tuple:
        """Portas a procurar: clássicas + porta stealth real (sem duplicar)."""
        ports = list(FRIDA_PORTS)
        real = self._frida_port()
        if real not in ports:
            ports.append(real)
        return tuple(ports)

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

    # ------------------------------------------------------------------
    # Vetores de dispositivo
    # ------------------------------------------------------------------
    def check_frida_processes(self) -> dict:
        """Detecta processos do Frida no dispositivo (``ps -A | grep frida``).

        Procura por ``frida-server``, ``frida-helper`` e ``gum-js-loop``.

        Returns:
            Dict com ``detected``, ``evidence`` (linhas) e ``details``.
        """
        res = self.dm.run_shell("ps -A 2>/dev/null | grep -i frida")
        evidence = [
            line.strip()
            for line in res["stdout"].splitlines()
            if "frida" in line.lower() or "gum-js" in line.lower()
        ]
        if not res["ok"] and res["stderr"]:
            return {
                "detected": False,
                "evidence": [],
                "details": "ps/grep indisponível",
                "error": res["stderr"],
            }
        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "details": (
                f"Processos Frida ativos: {evidence}" if detected
                else "Nenhum processo Frida detectado via ps"
            ),
        }
        logger.debug("check_frida_processes: detected=%s", detected)
        return result

    def check_frida_ports(self) -> dict:
        """Detecta as portas padrão do frida-server (27042/27043).

        Usa ``netstat``/``ss`` quando disponíveis e faz fallback para a
        leitura de ``/proc/net/tcp`` e ``/proc/net/tcp6``.

        Returns:
            Dict com ``detected``, ``evidence`` e ``details``.
        """
        evidence: List[str] = []
        ports = self._frida_ports()
        hex_ports = [f"{port:04X}" for port in ports]

        def _has_port(line: str) -> bool:
            # Casa ":27042" exato (evita falso positivo em portas efêmeras
            # que contenham o número como substring).
            return any(f":{port}" in line for port in ports)

        # 1) netstat (quando instalado).
        res = self.dm.run_shell("netstat -tlnp 2>/dev/null")
        if res["ok"]:
            for line in res["stdout"].splitlines():
                if _has_port(line):
                    evidence.append(f"netstat: {line.strip()}")

        # 2) ss (substituto moderno do netstat).
        if not evidence:
            res = self.dm.run_shell("ss -tlnp 2>/dev/null")
            if res["ok"]:
                for line in res["stdout"].splitlines():
                    if _has_port(line):
                        evidence.append(f"ss: {line.strip()}")

        # 3) Fallback: /proc/net/tcp(.6) — porta em hex uppercase.
        if not evidence:
            for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
                res = self.dm.run_shell(f"cat {proc_file} 2>/dev/null")
                if not res["ok"]:
                    continue
                for line in res["stdout"].splitlines()[1:]:
                    upper = line.upper()
                    for hex_port in hex_ports:
                        if f":{hex_port}" in upper:
                            evidence.append(f"{proc_file}: {line.strip()}")
                            break

        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "ports_checked": list(ports),
            "details": (
                f"Portas Frida abertas: {evidence}" if detected
                else f"Nenhuma porta Frida ({ports}) aberta"
            ),
        }
        logger.debug("check_frida_ports: detected=%s", detected)
        return result

    @staticmethod
    def _enumerate_module_names(sess: object) -> List[str]:
        """Lista os nomes dos módulos carregados no processo da sessão.

        Delega a :func:`script_loader.enumerate_module_names` (compartilhado
        com o Anti-Hooking): ``session.enumerate_modules()`` quando existir
        e, no Frida 17+ (onde esse método não existe), injeta o script de
        enumeração e lê a lista via RPC.

        Args:
            sess: Sessão Frida ativa.

        Returns:
            Lista com os nomes dos módulos (possivelmente vazia).

        Raises:
            Exception: erros do Frida propagam ao chamador.
        """
        return enumerate_module_names(sess)

    def check_frida_libraries(
        self, pid: int, session: Optional[object] = None
    ) -> dict:
        """Enumera módulos do processo alvo procurando por libs do Frida.

        Args:
            pid: PID do processo alvo.
            session: Sessão Frida ativa (opcional). Se ausente, tenta
                anexar via ``DeviceManager``.

        Returns:
            Dict com ``detected``, ``evidence`` (nomes de módulos) e
            ``details``. Em erro de attach/enumeração: ``detected=False``
            + ``error``.
        """
        sess = session
        attached_here = False
        if sess is None:
            try:
                f = self.dm._require_frida()
                device = self.dm._frida_device()
                sess = device.attach(pid)
                attached_here = True
            except Exception as exc:
                return {
                    "detected": False,
                    "evidence": [],
                    "details": "Não foi possível anexar para enumerar módulos",
                    "error": str(exc),
                }

        evidence: List[str] = []
        own_package = getattr(self.dm, "last_spawn_package", None)
        try:
            for name in self._enumerate_module_names(sess):
                lowered = name.lower()
                if any(
                    _contains_token(lowered, k, ignore=own_package)
                    for k in FRIDA_KEYWORDS
                ):
                    evidence.append(name)
        except Exception as exc:
            return {
                "detected": False,
                "evidence": [],
                "details": "enumerate_modules falhou",
                "error": str(exc),
            }
        finally:
            if attached_here:
                try:
                    sess.detach()
                except Exception:
                    logger.debug("Falha ao detach da sessão temporária", exc_info=True)

        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "details": (
                f"Módulos Frida carregados no processo: {evidence}" if detected
                else "Nenhum módulo Frida carregado no processo alvo"
            ),
        }
        logger.debug("check_frida_libraries: detected=%s", detected)
        return result

    def check_frida_threads(self, pid: int) -> dict:
        """Compara nomes de threads do processo com assinaturas Frida.

        Lê ``/proc/<pid>/task/*/comm`` no dispositivo e procura por
        ``gum-js-loop``, ``pool-frida`` e ``frida-agent``.

        ``gmain`` é o loop do GLib e aparece em qualquer app que use
        uma biblioteca GLib — sozinho, ele não é evidência de nada, e
        por isso só corrobora quando outra thread de assinatura Frida
        está presente.

        Returns:
            Dict com ``detected``, ``evidence`` e ``details``.
        """
        runner = getattr(self.dm, "run_shell_root", None)
        res = (
            runner(f"cat /proc/{pid}/task/*/comm 2>/dev/null")
            if callable(runner)
            else self.dm.run_shell(f"cat /proc/{pid}/task/*/comm 2>/dev/null")
        )
        if not res["ok"] and not res["stdout"]:
            return {
                "detected": False,
                "evidence": [],
                "details": f"Não foi possível ler threads do pid {pid}",
                "error": res["stderr"] or f"rc={res['rc']}",
            }

        names = [
            line.strip().lower()
            for line in res["stdout"].splitlines()
            if line.strip()
        ]
        specific = [n for n in names if any(t in n for t in FRIDA_THREAD_NAMES)]
        weak = [n for n in names if any(t in n for t in FRIDA_THREAD_WEAK_NAMES)]
        detected = bool(specific)
        evidence = list(specific)
        if detected:
            evidence.extend(weak)
        if detected:
            details = f"Threads Frida no processo: {evidence}"
        elif weak:
            details = (
                "Nenhuma thread Frida conhecida no processo "
                f"(thread genérica: {weak})"
            )
        else:
            details = "Nenhuma thread Frida conhecida no processo"
        result = {
            "detected": detected,
            "evidence": evidence,
            "details": details,
        }
        logger.debug("check_frida_threads: detected=%s", detected)
        return result

    # ------------------------------------------------------------------
    # Detecção pelo app
    # ------------------------------------------------------------------
    def check_frida_detection_in_app(
        self,
        session: object,
        on_script_loaded: Optional[object] = None,
        window: int = 12,
        pid: Optional[int] = None,
        package_name: Optional[str] = None,
        logcat_mark: Optional[int] = None,
    ) -> dict:
        """Observa se o app alvo executa detecção de Frida em runtime.

        Injeta um script de observação que intercepta (sem bloquear)
        ``File.exists`` em paths Frida, ``Runtime.exec``/``ProcessBuilder``
        com strings 'frida', ``strstr``/``strcmp`` em libc, ``connect``
        nas portas Frida, ``open``/``openat`` e ``access``/``stat`` de
        paths Frida, coletando as chamadas pela janela de observação.
        Também carrega o ``kill_trace.js`` e correlaciona o logcat para
        distinguir reação do RASP de crash causado pela instrumentação.

        Args:
            session: Sessão Frida ativa sobre o app alvo.
            on_script_loaded: Callback chamado logo após ``script.load()`` —
                usado pelo pipeline para ``resume`` de spawn suspenso, de
                modo que os hooks estejam ativos antes do código do app.
            window: Janela de observação em segundos.
            pid: PID do processo alvo (para monitorar se o app morre).
            package_name: Package name do alvo (filtro do logcat).
            logcat_mark: Marcador de logcat tirado antes do spawn.

        Returns:
            Dict com ``detection_methods_found``, ``vulnerable``,
            ``app_alive_at_end``, ``observation_status``, ``death_cause``,
            ``death_classification``, ``baseline`` e ``logcat``.
        """
        found: List[str] = []
        neutralized: List[str] = []
        bypass_logs: List[str] = []
        script_errors: List[str] = []
        script = None
        java_script = None
        kill_script = None
        java_load_error: Optional[str] = None
        stealth_loaded: List[tuple] = []
        resumed = False
        died_after: Optional[int] = None
        try:

            def on_message(message, data):  # noqa: ANN001 - assinatura frida
                if message.get("type") == "send":
                    payload = message.get("payload", {})
                    if payload.get("type") == "frida-detection-error":
                        # Diagnóstico do próprio script (hook não instalou) —
                        # não é uma detecção pelo app.
                        logger.warning(
                            "Hook de observação frida não instalou: %s",
                            payload.get("message"),
                        )
                        return
                    if payload.get("type") == "app-kill":
                        text = str(payload.get("message") or "")
                        # O prelúdio do kill_trace deixou de usar
                        # ``app-kill``; ainda assim, só um kill com
                        # chamada/pilha é evidência de auto-destruição.
                        if not _is_actual_kill(text):
                            logger.debug("Evento de kill_trace sem pilha ignorado: %s", text)
                            return
                        entry = "app_kill: " + text
                        if entry not in found:
                            found.append(entry)
                            logger.info("App encerrou via kill trace -> %s", entry)
                        return
                    if payload.get("type") == "bypass-evidence":
                        text = str(payload.get("message") or payload.get("detail") or "")
                        if text and text not in neutralized:
                            neutralized.append(text)
                        return
                    if payload.get("type") == "raspilot-bypass":
                        text = str(payload.get("message") or "")
                        if text and text not in bypass_logs:
                            bypass_logs.append(text)
                        return
                    if payload.get("type") in (
                        "raspilot-script-error", "frida-detection-error"
                    ):
                        text = str(payload.get("message") or "")
                        if text and text not in script_errors:
                            script_errors.append(text)
                        return
                    if payload.get("type") == "raspilot-kill-trace-ready":
                        # Ciclo de vida do script de diagnóstico: o
                        # carregamento não é um kill.
                        logger.debug("kill_trace carregado: %s", payload.get("message"))
                        return
                    if payload.get("type") != "frida-detection":
                        # Mensagens de ciclo de vida do prelude
                        # (raspilot-java-ready, bootstrap, script-error)
                        # não são detecção do app. Payloads sem ``type`` são
                        # aceitos por compatibilidade com scripts antigos.
                        if payload.get("type") is not None or not (
                            payload.get("method") or payload.get("detail")
                        ):
                            return
                    method = payload.get("method", "?")
                    detail = payload.get("detail", "")
                    entry = f"{method}: {detail}"
                    if method in FRIDA_WEAK_METHODS:
                        logger.debug("Sinal fraco de Frida ignorado: %s", entry)
                        return
                    if entry not in found:
                        found.append(entry)
                        logger.info("App executou detecção de Frida -> %s", entry)
                elif message.get("type") == "error":
                    logger.debug("Erro no script de detecção: %s", message.get("description"))

            if self.mode == "stealth":
                stealth_loaded = load_stealth(
                    session,
                    on_message=on_message,
                    replacements=self._script_replacements(),
                    include_proc_filter=True,
                )
            # Fase 1 (antes do resume): hooks nativos, sem bridge Java.
            # Rápido o suficiente para não estourar o start timeout.
            script = load_script(
                session,
                DETECTION_SCRIPT,
                on_message=on_message,
                name="raspilot-detect-native",
                replacements=self._script_replacements(java_only=False),
                with_java_bridge=False,
                load_timeout=5.0,
            )
            if on_script_loaded is not None:
                on_script_loaded()
                resumed = True
            # Fase 2 (após o resume): hooks Java. A bridge carrega com o
            # app rodando, sem risco de start timeout.
            if self.no_java:
                java_load_error = None
            else:
                try:
                    java_script = load_script(
                        session,
                        DETECTION_SCRIPT,
                        on_message=on_message,
                        name="raspilot-detect-java",
                        replacements=self._script_replacements(java_only=True),
                        with_java_bridge=True,
                        load_timeout=5.0,
                    )
                except Exception as exc:
                    java_load_error = str(exc)
                    logger.warning(
                        "Hooks Java de observação não carregaram: %s", exc
                    )
            if java_load_error is None and not self.no_java:
                # O kill_trace é diagnóstico e usa Java: carregado por último.
                try:
                    kill_script = load_script_file(
                        session, KILL_TRACE_SCRIPT, on_message=on_message,
                        name="raspilot-kill-trace", load_timeout=3.0,
                    )
                except Exception:
                    logger.debug("kill_trace.js indisponível no anti-frida", exc_info=True)
            for elapsed in range(max(1, int(window))):
                time.sleep(OBSERVATION_POLL_INTERVAL)
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    died_after = elapsed + 1
                    logger.info(
                        "Processo %s encerrou durante a observação (~%ss)", pid, died_after
                    )
                    break
        except Exception as exc:
            logger.warning("Falha ao observar detecção de Frida no app", exc_info=True)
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

            found: List[str] = []
            kind = str(failure.get("kind", "unknown"))
            agent_terminated = bool(
                logcat.get("agent_terminated") or kind == "rasp_agent_terminated"
            )
            # Só evidência específica de Frida sustenta detecção. TLS,
            # debug e root pertencem a outros vetores. ``agent_terminated``
            # não invalida essa evidência: a morte do agente pode ser a
            # CONSEQUÊNCIA da detecção (o app mata o agente depois de
            # perceber a instrumentação), e não apenas um crash isolado.
            frida_signals = _logcat_frida_signals(logcat)
            if frida_signals:
                found.extend(frida_signals)
                if app_alive is False:
                    found.append(
                        "app_terminated: sessão encerrada durante o carregamento "
                        "(reação do RASP)"
                    )
                    if death_cause:
                        found.append(
                            f"app_kill_external: {death_cause.get('summary', '?')}"
                        )
                return {
                    "detection_methods_found": found,
                    "vulnerable": False,
                    "app_alive_at_end": app_alive,
                    "observed": True,
                    "observation_status": (
                        "rasp_reaction" if app_alive is False else "ok"
                    ),
                    "death_cause": death_cause,
                    "death_classification": (
                        "rasp_reaction" if app_alive is False else None
                    ),
                    "baseline": baseline,
                    "logcat": logcat,
                    "logcat_evidence": format_evidence(logcat),
                    "details": (
                        "Sessão encerrada durante o carregamento com evidência "
                        "específica de detecção de Frida"
                    ),
                }

            if agent_terminated:
                # Agente derrubado dentro do processo: falha da
                # instrumentação, não reação do app.
                return {
                    "detection_methods_found": [],
                    "vulnerable": None,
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
                error = (
                    f"sessão encerrada antes da instalação dos hooks: {exc}"
                )
            return {
                "detection_methods_found": [],
                "vulnerable": None,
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
        # Rechecagem tardia: reações de RASP costumam ser assíncronas e
        # podem encerrar o processo alguns segundos depois da janela
        # (inclusive após o teardown dos scripts).
        if died_after is None and pid is not None:
            time.sleep(max(0.0, POST_WINDOW_RECHECK_SECONDS))
            try:
                if self.dm.is_app_alive(pid) is False:
                    died_after = max(1, int(window))
                    logger.info("Processo %s morreu após a janela de observação", pid)
            except Exception:
                logger.debug("Falha na rechecagem de vida", exc_info=True)
        app_alive = (died_after is None) if pid is not None else None
        death_cause: Optional[dict] = None
        death_classification: Optional[str] = None
        observation_status = "ok"
        error: Optional[str] = None

        # Evidências de segurança vistas apenas no logcat (sem hooks).
        # Uma linha por categoria, para não inflar o resultado com um
        # stack trace inteiro do agente.
        for entry in _logcat_frida_signals(logcat):
            if entry not in found:
                found.append(entry)
        if logcat.get("agent_terminated") and not found:
            # O agente Frida foi derrubado dentro do processo (stack em
            # runtime.cc) sem nenhum sinal específico de detecção antes
            # disso: é falha da instrumentação, não prova de que o app
            # detectou o Frida — a observação fica inconclusiva. Quando
            # há sinais de detecção (``found``) anteriores à queda do
            # agente, a morte do agente é a CONSEQUÊNCIA da detecção, e
            # não descarta a evidência já capturada.
            observation_status = "inconclusive"
            error = (
                "o agente de instrumentação terminou dentro do processo "
                "alvo; a observação é inconclusiva"
            )

        if app_alive and self.no_java and not found:
            observation_status = "native_only"
            error = (
                "hooks Java desativados (--no-java); a observação nativa não "
                "encontrou detecção de Frida"
            )
        elif app_alive and java_load_error and not found:
            observation_status = "error"
            error = (
                "hooks Java de observação não carregaram e nenhuma detecção "
                f"foi observada: {java_load_error}"
            )

        if app_alive is False:
            try:
                death_cause = self.dm.capture_death_cause(
                    pid=pid, package=package_name
                )
            except Exception:
                logger.debug("Falha ao capturar causa da morte", exc_info=True)
            logcat_death = logcat.get("death") or {}
            logcat_rasp = bool(_logcat_frida_signals(logcat))
            kill_traced = any(item.startswith("app_kill") for item in found)
            agent_terminated = bool(logcat.get("agent_terminated"))

            if agent_terminated and not found:
                # Falha da instrumentação, não "proteção resistiu" — só
                # quando não há evidência de detecção prévia (``found``).
                death_classification = "agent_terminated"
                observation_status = "inconclusive"
                error = (
                    "o agente de instrumentação terminou dentro do processo "
                    "alvo; não é possível atribuir a morte ao RASP"
                )
            elif agent_terminated:
                # O app detectou o Frida (``found`` já preenchido) e o
                # agente morreu em seguida: a morte é consequência da
                # detecção, não invalida a evidência já capturada.
                death_classification = "rasp_kill"
            elif kill_traced:
                death_classification = "rasp_kill"
            elif baseline_died:
                # O app já morre sozinho sem instrumentação. Não dá para
                # isolar uma reação ao Frida — o resultado é inconclusivo.
                death_classification = "baseline_death"
                observation_status = "baseline_death"
                error = (
                    "app encerrou no baseline sem instrumentação; não é possível "
                    "isolar uma reação ao Frida"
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
                # Sem logcat/baseline disponíveis para atribuir a causa: a
                # morte não pode ser confirmada como reação de RASP nem como
                # crash comum. Tratá-la como detecção infla "app detectou
                # Frida" sem nenhuma evidência de segurança — o resultado
                # correto aqui é inconclusivo, não uma suposição otimista.
                death_classification = "unclassified_death"
                observation_status = "inconclusive"
                error = (
                    "app encerrou sem logcat/baseline disponível para atribuir "
                    "a causa; resultado inconclusivo"
                )

            if death_classification in ("rasp_kill", "rasp_reaction"):
                found.append(
                    f"app_terminated: processo encerrou ~{died_after}s após resume "
                    f"({death_classification})"
                )
                if death_cause:
                    summary = death_cause.get("summary", "?")
                    entry = f"app_kill_external: {summary}"
                    if entry not in found:
                        found.append(entry)

        if app_alive is None and observation_status == "ok" and not found:
            observation_status = "inconclusive"
            error = (
                "pid do app desconhecido; não foi possível confirmar a "
                "liveness da observação"
            )
        vulnerable = (
            None
            if observation_status in (
                "crashed", "baseline_death", "error", "native_only", "inconclusive",
            )
            else (not found)
        )
        result = {
            "detected": bool(found),
            "detection_methods_found": found,
            "vulnerable": vulnerable,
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
                f"App detectou Frida via: {'; '.join(found)}" if found
                else "App não executou nenhuma detecção de Frida observada"
            ),
        }
        if error:
            result["error"] = error
        logger.info(
            "check_frida_detection_in_app: vulnerable=%s methods=%s death=%s",
            vulnerable, found, death_classification,
        )
        return result

    # ------------------------------------------------------------------
    # Bypass (evasão ativa)
    # ------------------------------------------------------------------
    def attempt_bypass(self, package_name: str, window: int = 12) -> dict:
        """Tenta sobreviver à instrumentação com a evasão anti-Frida.

        A fase de observação mede se o app detecta o Frida. Esta fase
        responde outra pergunta: com os artefatos nativos ocultos antes
        do resume, o app continua vivo e deixa de reagir?

        A evasão é carregada **antes** do resume (``load_stealth``), para
        que os hooks de ``/proc``, strings e auto-destruição estejam
        ativos antes do código do app. O bypass não carrega o script de
        observação de detecção: ele mede a reação do app (morte/logcat e
        ações neutralizadas), não a mera chamada de comparação.

        Args:
            package_name: Package name do alvo.
            window: Janela de observação em segundos.

        Returns:
            Dict com ``success`` (bool|None), ``method``, ``app_alive_at_end``,
            ``neutralized``, ``bypass_logs``, ``detection_signals``,
            ``error`` e ``timestamp``.
        """
        if self.mode == "detect":
            return {
                "success": None,
                "method": "stealth",
                "skipped_reason": "modo detect: bypass anti-Frida não executado",
                "app_alive_at_end": None,
                "neutralized": [],
                "bypass_logs": [],
                "detection_signals": [],
                "timestamp": _now_iso(),
            }
        if not package_name:
            return {
                "success": None,
                "method": "stealth",
                "skipped_reason": "package name ausente",
                "app_alive_at_end": None,
                "neutralized": [],
                "bypass_logs": [],
                "detection_signals": [],
                "timestamp": _now_iso(),
            }

        neutralized: List[str] = []
        bypass_logs: List[str] = []
        detection_signals: List[str] = []
        script_errors: List[str] = []
        stealth_loaded: List[tuple] = []
        stealth_missing: List[str] = []
        session = None
        pid: Optional[int] = None
        resumed = False
        error: Optional[str] = None
        java_load_error: Optional[str] = None
        boot_java_error: Optional[str] = None
        kill_script = None
        java_bypass_script = None
        boot_java_script = None
        logcat_mark = None
        try:
            marker = getattr(self.dm, "logcat_mark", None)
            if callable(marker):
                logcat_mark = marker()

            def on_message(message, data):  # noqa: ANN001 - assinatura frida
                if message.get("type") != "send":
                    return
                payload = message.get("payload", {})
                ptype = payload.get("type")
                text = str(payload.get("message") or payload.get("detail") or "")
                if ptype == "raspilot-bypass" and text:
                    if text not in bypass_logs:
                        bypass_logs.append(text)
                elif ptype == "raspilot-neutralized" and text:
                    if text not in neutralized:
                        neutralized.append(text)
                elif ptype == "bypass-evidence" and text:
                    # Evidência real de ação exercitada e neutralizada
                    # (mesmo contrato usado pelo bypass anti-hook).
                    if text not in neutralized:
                        neutralized.append(text)
                elif ptype == "frida-detection" and text:
                    if text not in detection_signals:
                        detection_signals.append(text)
                elif ptype == "app-kill":
                    if _is_actual_kill(text):
                        entry = "app_kill: " + text
                        if entry not in bypass_logs:
                            bypass_logs.append(entry)
                    else:
                        logger.debug("Evento de kill_trace sem pilha ignorado: %s", text)
                elif ptype == "raspilot-kill-trace-ready":
                    logger.debug("kill_trace carregado no bypass: %s", text)
                elif ptype in ("frida-detection-error", "raspilot-script-error"):
                    if text:
                        script_errors.append(text)

            session = self.dm.spawn_app(package_name, resume=False)
            pid = getattr(self.dm, "last_spawn_pid", None)
            if pid is None:
                pid = self.dm.get_app_pid(package_name)

            stealth_loaded = load_stealth(
                session,
                on_message=on_message,
                replacements=self._script_replacements(),
                include_proc_filter=True,
                load_native_frida=True,
            )
            # ``load_stealth`` devolve explicitamente as camadas que
            # falharam. Uma camada ausente não pode ser confundida com
            # "app sobreviveu porque a evasão funcionou".
            stealth_missing = list(getattr(stealth_loaded, "missing", []) or [])
            # Fase Java "boot" antes do resume: tenta instalar os hooks das
            # classes do boot class loader (File/Runtime/ClassLoader) caso a
            # bridge já esteja disponível. Timeout curto e falha silenciosa:
            # a fase Java pós-resume continua sendo o caminho normal.
            if not self.no_java:
                try:
                    boot_java_script = load_script_file(
                        session,
                        ANTI_FRIDA_BYPASS_SCRIPT,
                        on_message=on_message,
                        replacements=self._script_replacements(java_only=True),
                        with_java_bridge=True,
                        name="raspilot-frida-bypass-boot",
                        load_timeout=PRE_RESUME_JAVA_TIMEOUT,
                    )
                except Exception as exc:
                    boot_java_error = str(exc)
                    logger.debug(
                        "Fase Java boot do bypass anti-Frida indisponível: %s", exc
                    )
            self.dm.resume_app()
            resumed = True
            if not self.no_java:
                # Fase Java da evasão, depois do resume e com a bridge:
                # sem esta carga, File.exists/Runtime.exec/ProcessBuilder
                # do bypass nunca eram instalados.
                try:
                    java_bypass_script = load_script_file(
                        session,
                        ANTI_FRIDA_BYPASS_SCRIPT,
                        on_message=on_message,
                        replacements=self._script_replacements(java_only=True),
                        with_java_bridge=True,
                        name="raspilot-frida-bypass-java",
                        load_timeout=5.0,
                    )
                except Exception as exc:
                    java_load_error = str(exc)
                    logger.warning(
                        "Hooks Java do bypass anti-Frida não carregaram: %s", exc
                    )
                try:
                    kill_script = load_script_file(
                        session,
                        KILL_TRACE_SCRIPT,
                        on_message=on_message,
                        name="raspilot-frida-bypass-killtrace",
                        load_timeout=3.0,
                    )
                except Exception:
                    kill_script = None
                    logger.debug("kill_trace indisponível no bypass anti-Frida", exc_info=True)
            for _ in range(max(1, int(window))):
                time.sleep(OBSERVATION_POLL_INTERVAL)
                # None = estado desconhecido: continua observando.
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    break
            app_alive = None
            if pid is not None:
                try:
                    app_alive = self.dm.is_app_alive(pid)
                except Exception:
                    app_alive = None
        except Exception as exc:
            error = str(exc)
            logger.warning("Bypass anti-Frida falhou", exc_info=True)
            app_alive = None
        finally:
            if not resumed:
                try:
                    self.dm.resume_app()
                except Exception:
                    logger.debug("Falha ao retomar app após bypass", exc_info=True)
            try:
                if kill_script is not None:
                    safe_unload(kill_script)
            except Exception:
                logger.debug("Falha ao descarregar kill_trace", exc_info=True)
            safe_unload(java_bypass_script)
            safe_unload(boot_java_script)
            unload_stealth(stealth_loaded)
            safe_detach(session)

        # Rechecagem tardia após o teardown: RASP pode matar o processo
        # alguns segundos depois da injeção, já com os hooks removidos.
        if app_alive is not False and pid is not None:
            time.sleep(max(0.0, POST_WINDOW_RECHECK_SECONDS))
            try:
                rechecked = self.dm.is_app_alive(pid)
                if rechecked is False:
                    app_alive = False
                    logger.info("Processo %s morreu após o bypass", pid)
            except Exception:
                logger.debug("Falha na rechecagem de vida do bypass", exc_info=True)

        logcat = {}
        if logcat_mark is not None:
            try:
                logcat = analyze_since(self.dm, logcat_mark, package_name, pid)
            except Exception:
                logger.debug("Falha ao correlacionar logcat no bypass", exc_info=True)

        failure = classify_failure(logcat, self._baseline()) if logcat else {}
        logcat_rasp = bool(_logcat_frida_signals(logcat))
        agent_terminated = bool(
            logcat.get("agent_terminated")
            or failure.get("kind") == "rasp_agent_terminated"
        )
        instrumentation_issue = bool(
            logcat.get("instrumentation_kill")
            or agent_terminated
            or failure.get("kind") in ("start_timeout", "instrumentation_crash")
        )
        # Self-reports de instalação provam que a instrumentação está
        # ativa; são evidência de bypass exercitado, mas nunca substituem
        # uma neutralização/detecção concreta.
        installed_hook = any(
            marker in log
            for log in bypass_logs
            for marker in ("hookado", "substituído", "instalado")
        )
        # Self-report de instalação ("hookado"/"instalado") nunca conta
        # como vitória: exige neutralização real ou detecção observada.
        evidence = bool(neutralized) or bool(detection_signals)
        if error:
            success = None
            reason = f"bypass anti-Frida: {error}"
        elif instrumentation_issue:
            success = None
            reason = (
                "a instrumentação caiu durante o bypass; resultado "
                "inconclusivo"
            )
        elif app_alive is False:
            failure_kind = str((failure or {}).get("kind") or "unknown")
            attributed = bool((failure or {}).get("is_rasp") or logcat_rasp)
            if attributed and not instrumentation_issue:
                success = False
                reason = (
                    "app encerrou durante o bypass: a proteção resistiu à "
                    "evasão"
                )
            else:
                success = None
                reason = (
                    "app encerrou durante o bypass sem reação RASP "
                    f"atribuível ({failure_kind}); resultado inconclusivo"
                )
        elif logcat_rasp:
            success = False
            reason = "logcat registrou reação de RASP específica de Frida"
        elif java_load_error:
            success = None
            reason = (
                "camada Java do bypass não carregou; resultado inconclusivo"
            )
        elif script_errors and not evidence:
            success = None
            reason = (
                "erros de script impediram confirmar a evasão; resultado "
                f"inconclusivo: {'; '.join(script_errors[:3])}"
            )
        elif stealth_missing:
            success = None
            reason = (
                "camadas de stealth não carregaram; a evasão está incompleta: "
                + ", ".join(stealth_missing)
            )
        elif app_alive is True:
            if evidence:
                success = True
                reason = (
                    "app sobreviveu à evasão"
                    + (" com ações neutralizadas" if neutralized else "")
                )
            else:
                success = None
                reason = (
                    "bypass não exercitado: nenhuma neutralização, detecção "
                    "ou gancho instalado foi observado"
                )
        else:
            success = None
            reason = "não foi possível confirmar o estado do app"

        result = {
            "success": success,
            "method": "stealth",
            "app_alive_at_end": app_alive,
            "stealth_loaded": [
                os.path.basename(path) for path, _ in stealth_loaded
            ],
            "stealth_missing": stealth_missing,
            "neutralized": neutralized,
            "bypass_logs": bypass_logs,
            "detection_signals": detection_signals,
            "script_errors": script_errors,
            "java_load_error": java_load_error,
            "boot_java_loaded": boot_java_script is not None,
            "boot_java_error": boot_java_error,
            "logcat": logcat,
            "details": reason,
            "timestamp": _now_iso(),
        }
        if success is None:
            result["skipped_reason"] = reason
        if error:
            result["error"] = error
        logger.info(
            "Bypass anti-Frida: success=%s alive=%s neutralized=%s",
            success, app_alive, len(neutralized),
        )
        return result

    # ------------------------------------------------------------------
    # Consolidação
    # ------------------------------------------------------------------
    def run_all(
        self,
        session: object,
        pid: int,
        on_script_loaded: Optional[object] = None,
        window: int = 12,
        package_name: Optional[str] = None,
        logcat_mark: Optional[int] = None,
        app_detection: Optional[dict] = None,
        static_profile: Optional[dict] = None,
    ) -> dict:
        """Consolida presença de Frida e capacidade de detecção do app.

        ``vulnerable=True`` significa que o app **não** detectou/bloqueou
        o Frida (falha de RASP). ``vulnerable=False`` significa que o app
        possui detecção ativa (evidência registrada). ``vulnerable=None``
        com ``error`` significa observação inconclusiva (ex: crash da
        instrumentação), que o reporter mapeia para ``ERROR``.

        Args:
            session: Sessão Frida ativa sobre o app alvo.
            pid: PID do processo alvo.
            on_script_loaded: Callback de resume pós-load do script de
                observação (ver ``check_frida_detection_in_app``).
            window: Janela de observação em segundos.
            package_name: Package name do alvo (para logcat).
            logcat_mark: Marcador de logcat tirado antes do spawn.
            app_detection: Observação pré-calculada (opcional).
            static_profile: Perfil estático do APK (opcional). Quando
                disponível, distingue "app sem proteção anti-Frida" de
                "proteção existe, mas não foi observada".

        Returns:
            Dict com ``vulnerable`` (bool|None), ``frida_present``,
            ``checks`` (por vetor), ``app_detection`` (dict),
            ``static_detection``, ``protection_detected``,
            ``status_hint``, ``baseline`` e ``timestamp`` (ISO8601).
        """
        # Observação primeiro: o app está suspenso desde o spawn. Instalar
        # os hooks nativos e retomar o quanto antes evita o start timeout
        # do ActivityManager. Os vetores de dispositivo rodam depois.
        if app_detection is None:
            app_detection = self.check_frida_detection_in_app(
                session,
                on_script_loaded=on_script_loaded,
                window=window,
                pid=pid,
                package_name=package_name,
                logcat_mark=logcat_mark,
            )
        checks = {
            "frida_processes": self.check_frida_processes(),
            "frida_ports": self.check_frida_ports(),
            "frida_threads": self.check_frida_threads(pid),
        }
        if app_detection.get("session_unsafe"):
            checks["frida_libraries"] = {
                "detected": False,
                "evidence": [],
                "details": "enumeração pulada: sessão Frida degradada",
                "skipped": True,
            }
        else:
            checks["frida_libraries"] = self.check_frida_libraries(pid, session=session)

        frida_present = any(res.get("detected") for res in checks.values())
        vulnerable = app_detection.get("vulnerable")

        # A análise estática responde "o APK contém checagem anti-Frida?".
        # Sem ela, o veredito antigo dizia "bypass venceu" para qualquer
        # app que não reagisse ao Frida — inclusive apps sem proteção.
        static_view = vector_view(static_profile, "frida")
        static_confidence = (static_view or {}).get("confidence")
        # Achados genéricos (ex: string "frida" em um nome de classe ou em
        # texto de UI) não bastam para afirmar que existe proteção anti-Frida.
        # Só evidência de alta confiança entra no veredito; medium/low fica
        # como contexto no relatório.
        static_present = bool(
            static_view
            and static_view.get("present")
            and static_confidence == "high"
        )
        # ``detected`` só existia no fluxo combinado; o fluxo standalone
        # expõe os sinais capturados em ``detection_methods_found``. Sem
        # o fallback, uma observação que termina em crash descartava
        # sinais reais já capturados e o veredito dizia "sem proteção"
        # com "Detectado" no relatório — o bypass nem era tentado.
        detected_by_app = (
            bool(app_detection.get("detected"))
            or bool(app_detection.get("detection_methods_found"))
            or (app_detection.get("vulnerable") is False)
        )
        protection_detected = static_present or detected_by_app
        protection_sources = []
        if static_present:
            protection_sources.append(
                "static_asc"
                if (static_view or {}).get("engine") == "asc"
                else "static_apk"
            )
        if detected_by_app:
            protection_sources.append("dynamic")

        status_hint = None
        verdict_reason = None
        # Consistência: se o app executou uma checagem, a proteção
        # funcionou mesmo que um resultado pré-calculado diga o contrário.
        if detected_by_app and vulnerable is not None:
            vulnerable = False
        if vulnerable is True and not detected_by_app:
            if static_view is not None:
                if static_present:
                    verdict_reason = (
                        "proteção anti-Frida identificada no APK, mas o app "
                        "não reagiu na janela de observação"
                    )
                else:
                    # Nenhuma proteção no APK e nenhuma reação em runtime:
                    # não houve bypass a vencer. N/A é mais honesto que
                    # FALHOU (que significa "a proteção resistiu mal").
                    vulnerable = None
                    status_hint = "N/A"
                    verdict_reason = (
                        "nenhuma proteção anti-Frida identificada no APK e "
                        "nenhuma detecção observada em runtime"
                    )

        static_detection = {
            "static_detected": static_present,
            "available": static_view is not None,
            "confidence": (static_view or {}).get("confidence"),
            "types": sorted(
                {
                    item.get("kind")
                    for item in (static_view or {}).get("findings", [])
                    if item.get("kind")
                }
            ),
            "evidence": [
                item.get("evidence")
                for item in (static_view or {}).get("findings", [])
                if item.get("evidence")
            ],
            "details": (
                "assinaturas/classes anti-Frida no APK"
                if static_present
                else (
                    "apenas indícios de baixa/média confiança (não usados no veredito)"
                    if (static_view or {}).get("present")
                    else (
                        "nenhuma assinatura anti-Frida no APK"
                        if static_view is not None
                        else "análise estática não executada"
                    )
                )
            ),
        }
        if static_view is not None:
            static_detection["asc"] = static_view

        bypass_details: Optional[dict] = None
        bypass_successful: Optional[bool] = None
        bypass_skipped_reason: Optional[str] = None
        bypass_method = "stealth"
        if self.mode == "detect":
            bypass_skipped_reason = "modo detect: bypass anti-Frida não executado"
        elif not protection_detected:
            bypass_skipped_reason = "sem proteção anti-Frida identificada"
        elif package_name:
            bypass_details = self.attempt_bypass(package_name, window=window)
            bypass_method = str(bypass_details.get("method") or "stealth")
            if bypass_details.get("success") is None:
                bypass_skipped_reason = str(
                    bypass_details.get("skipped_reason")
                    or bypass_details.get("error")
                    or "bypass anti-Frida inconclusivo"
                )
            else:
                bypass_successful = bool(bypass_details.get("success"))
        else:
            bypass_skipped_reason = "package name ausente"

        result = {
            "vulnerable": vulnerable,
            "frida_present": frida_present,
            # O RASPilot sobe o frida-server por definição: presença de
            # Frida aqui é esperada (injetada pela ferramenta), não uma
            # descoberta sobre o ambiente.
            "frida_injected_by_tool": frida_present,
            "frida_pid": pid,
            "checks": checks,
            "app_detection": app_detection,
            "static_detection": static_detection,
            "protection_detected": protection_detected,
            "protection_sources": protection_sources,
            "bypass_successful": bypass_successful,
            "bypass_method": bypass_method,
            "bypass_details": bypass_details,
            "bypass_skipped_reason": bypass_skipped_reason,
            "status_hint": status_hint,
            "verdict_reason": verdict_reason,
            "baseline": app_detection.get("baseline"),
            "timestamp": _now_iso(),
        }
        if static_view is not None:
            result["static_analysis"] = {
                "engine": static_view.get("engine"),
                "version": static_view.get("version"),
                "vector": "frida",
                "present": static_present,
                "confidence": static_view.get("confidence"),
                "owners": static_view.get("owners") or {},
                "app_evidence": bool(static_view.get("app_evidence")),
                "coverage": static_view.get("coverage"),
            }
        if app_detection.get("error") and status_hint is None:
            result["error"] = str(app_detection["error"])
        logger.info(
            "Anti-Frida: vulnerable=%s frida_present=%s status=%s",
            vulnerable, frida_present, app_detection.get("observation_status"),
        )
        return result
