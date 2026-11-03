/*
 * RASPilot — Proc Filter (script injetado via Frida).
 *
 * Filtra as leituras de /proc que apps RASP usam para detectar
 * instrumentação, escondendo os artefatos do próprio Frida:
 *   - /proc/.../maps: neutraliza linhas de libs de hook (frida, xposed,
 *     lsposed, gadget, gum-js...)
 *   - /proc/.../status: zera TracerPid (anti-ptrace)
 *   - /proc/net/tcp(6): remove as linhas das portas Frida 27042/27043
 *     (port-scan via /proc, comum em anti-frida)
 *   - /proc/net/unix: neutraliza sockets de loader/agente
 *   - /proc/.../task/.../comm e /proc/.../comm: oculta nomes de threads
 *     de hook (ex: gum-js-loop)
 *   - readlink de /proc/self/fd e /proc/self/map_files: reescreve o
 *     alvo quando ele aponta para loader/agente
 *
 * Implementado via rastreio compartilhado de fds, streams FILE e DIR em
 * open/openat/open64/fopen/fdopen/opendir/dup/fcntl e filtro do conteúdo
 * em read/pread/readv/preadv/fgets/readdir. read/pread usam um gate
 * CModule (arm64/x64) que chama o JS só para fds rastreados; sem CModule
 * ou em ABI 32-bit há um fast-path JS equivalente. Módulo de leitura (não
 * bloqueia paths comuns); o bloqueio de paths de frameworks fica no
 * anti_hooking_bypass.js. É observatório no host: reporta cada
 * neutralização via type 'raspilot-hooking-bypass' (vira evidência de
 * bypass).
 *
 * Java FileChannel/FileInputStream não precisam de hook Java: as leituras
 * de NIO/IO terminam em read(2)/pread(2)/readv(2), cobertas aqui.
 *
 * Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
 */

'use strict';

// Package do alvo, quando fornecido. Caminhos do próprio app podem conter
// palavras do catálogo (ex.: um package chamado "...frida..."); elas não
// são artefatos de instrumentação e não devem ser filtradas.
var RASPILOT_TARGET_PACKAGE = (typeof __RASPILOT_PACKAGE_QUOTED__ !== 'undefined')
    ? __RASPILOT_PACKAGE_QUOTED__
    : '';

// Tabelas compartilhadas entre a camada libc e a camada syscall. Manter
// uma única tabela evita que um fd aberto por syscall(openat) fique
// invisível para read() (e vice-versa).
var fdKind = {};
var fpKind = {};
var dirKind = {};
var SYSCALL_NR = null;
if (Process.arch === 'arm64') {
    SYSCALL_NR = {
        read: 63, openat: 56, close: 57, pread64: 67, readv: 65,
        preadv: 69, readlinkat: 78, newfstatat: 79, statx: 291,
        ptrace: 117
    };
} else if (Process.arch === 'x64') {
    SYSCALL_NR = {
        read: 0, open: 2, close: 3, pread64: 17, readv: 19,
        openat: 257, newfstatat: 262, readlinkat: 267, statx: 332,
        preadv: 295, ptrace: 101
    };
}

function report(msg) {
    try {
        send({ type: 'raspilot-hooking-bypass', message: msg });
    } catch (e) { /* host indisponível */ }
}

// Evidência de bypass: o app leu o arquivo de /proc e alguma indicação
// de framework foi de fato removida do conteúdo. Uma leitura sem
// qualquer remoção não é evidência de nada.
function reportEvidence(msg) {
    try {
        send({ type: 'bypass-evidence', message: msg });
    } catch (e) { /* host indisponível */ }
}

function setErrno(value) {
    try {
        var errnoFn = raspilotFindExport('libc.so', '__errno');
        if (errnoFn !== null) {
            var getErrno = new NativeFunction(errnoFn, 'pointer', []);
            getErrno().writeS32(value);
        }
    } catch (e) { /* best-effort */ }
}

// Casa um termo como TOKEN, e não como substring solta.
//
// A comparação por substring casava "frida" dentro do nome do pacote
// do próprio app e filtrava o /proc do app como se fosse artefato de
// instrumentação. A fronteira exige que o termo esteja isolado por
// caracteres não alfanuméricos.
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

var HOOK_KEYWORDS = [
    'frida', 'libfrida', 'xposed', 'lsposed', 'lspd', 'edxposed',
    'substrate', 'sandhook', 'yahfa', 'lsplant', 'whale', 'dobby',
    'riru', 'zygisk', 'gadget', 'gum-js', 'linjector', 'andhook',
    'shadowhook', 'libloader64_v8', 'libloader32_v7', 'lloader'
];

function matchesHookFramework(str) {
    try {
        if (str === null || str === undefined) { return false; }
        var lower = ('' + str).toLowerCase();
        if (RASPILOT_TARGET_PACKAGE) {
            lower = lower.split(
                String(RASPILOT_TARGET_PACKAGE).toLowerCase()
            ).join('');
        }
        for (var i = 0; i < HOOK_KEYWORDS.length; i++) {
            if (containsToken(lower, HOOK_KEYWORDS[i])) { return true; }
        }
    } catch (e) { /* best-effort */ }
    return false;
}

function repeatChar(ch, count) {
    var out = '';
    for (var i = 0; i < count; i++) { out += ch; }
    return out;
}

// Substitui marcadores por 'x' mantendo exatamente o mesmo comprimento.
// Usado em linhas de maps/net/readlink: nenhum buffer encolhe e nenhuma
// linha some, então o arquivo continua com o mesmo tamanho e estrutura.
function maskMarkers(text) {
    var out = '' + text;
    try {
        var lower = out.toLowerCase();
        for (var i = 0; i < HOOK_KEYWORDS.length; i++) {
            var term = HOOK_KEYWORDS[i];
            var idx = lower.indexOf(term);
            while (idx !== -1) {
                var before = idx === 0 ? '' : lower.charAt(idx - 1);
                var after = lower.charAt(idx + term.length);
                if (isTokenBoundary(before) && isTokenBoundary(after)) {
                    out = out.substring(0, idx) +
                        repeatChar('x', term.length) +
                        out.substring(idx + term.length);
                    lower = out.toLowerCase();
                }
                idx = lower.indexOf(term, idx + term.length);
            }
        }
    } catch (e) { /* best-effort */ }
    return out;
}

// 'maps' | 'status' | 'net' | 'unix' | 'comm' | null (não é /proc tratável).
function classifyProcPath(path) {
    try {
        var p = '' + path;
        if (p.indexOf('/proc/') !== 0) { return null; }
        if (p.indexOf('maps') !== -1) { return 'maps'; }
        if (p.indexOf('status') !== -1) { return 'status'; }
        if (p.indexOf('/net/unix') !== -1) { return 'unix'; }
        if (p.indexOf('/net/tcp') !== -1) { return 'net'; }
        if (p.indexOf('/comm') !== -1) { return 'comm'; }
    } catch (e) { /* best-effort */ }
    return null;
}

function isProcDir(path) {
    try {
        var p = '' + path;
        if (p.indexOf('/proc/') !== 0) { return false; }
        return p.indexOf('/proc/self/fd') === 0 ||
            p.indexOf('/proc/self/map_files') === 0 ||
            p.indexOf('/proc/') === 0;
    } catch (e) { /* best-effort */ }
    return false;
}

function kindLabel(kind) {
    if (kind === 'maps') { return '/proc/self/maps'; }
    if (kind === 'status') { return '/proc/self/status'; }
    if (kind === 'net') { return '/proc/net/tcp'; }
    if (kind === 'unix') { return '/proc/net/unix'; }
    return '/proc/.../comm';
}

function strToBytes(s) {
    var bytes = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) {
        bytes[i] = s.charCodeAt(i) & 0xff;
    }
    return bytes;
}

// ----------------------------------------------------------------------
// Filtros de conteúdo
// ----------------------------------------------------------------------
function sanitizeMapsLine(line) {
    var slash = line.indexOf('/');
    if (slash === -1) { return maskMarkers(line); }
    // Mantém os campos address/perms/offset/dev/inode intactos e troca
    // só o pathname por um caminho benigno de mesmo comprimento.
    var prefix = line.substring(0, slash);
    var pathLen = line.length - slash;
    var benign = '/data/app/base.apk';
    if (benign.length < pathLen) {
        benign += repeatChar('x', pathLen - benign.length);
    } else {
        benign = benign.substring(0, pathLen);
    }
    if (benign.charAt(0) !== '/') { benign = '/' + benign.substring(1); }
    return prefix + benign;
}

function filterMaps(text) {
    var lines = text.split('\n');
    var kept = [];
    var removed = 0;
    for (var i = 0; i < lines.length; i++) {
        if (matchesHookFramework(lines[i])) {
            // Não remove a linha: substitui o pathname por um benigno do
            // mesmo tamanho. Assim o número de linhas e o tamanho total
            // do maps continuam idênticos ao arquivo real.
            kept.push(sanitizeMapsLine(lines[i]));
            removed++;
            continue;
        }
        kept.push(lines[i]);
    }
    return {
        text: kept.join('\n'),
        changed: removed > 0,
        count: removed,
        label: 'linhas de libs de hook neutralizadas'
    };
}

function filterStatus(text) {
    var replaced = 0;
    var out = text.replace(/TracerPid:[ \t]*(\d+)/g, function (match, pid) {
        if (pid !== '0') {
            replaced++;
            return 'TracerPid:\t0';
        }
        return match;
    });
    return {
        text: out,
        changed: replaced > 0,
        count: replaced,
        label: 'TracerPid zerado'
    };
}

// Portas Frida em hex (uppercase) como aparecem em /proc/net/tcp(6).
// Inclui as portas clássicas e a porta stealth configurada no host. O
// hexadecimal é derivado da porta decimal em runtime: não há placeholder
// hexadecimal solto, então uma porta não substituída nunca gera JS
// inválido.
function hex4(value) {
    var n = Number(value);
    if (!isFinite(n) || n <= 0) { n = 27999; }
    var h = Math.floor(n).toString(16).toUpperCase();
    while (h.length < 4) { h = '0' + h; }
    return h.substring(h.length - 4);
}

var FRIDA_NET_PORT = (typeof __RASPILOT_FRIDA_PORT__ !== 'undefined')
    ? __RASPILOT_FRIDA_PORT__
    : 27999;
var FRIDA_NET_PORTS = ['69A2', '69A3', hex4(FRIDA_NET_PORT)];

function maskNetPorts(line) {
    var out = line;
    for (var p = 0; p < FRIDA_NET_PORTS.length; p++) {
        var port = FRIDA_NET_PORTS[p];
        if (!port) { continue; }
        var needle = ':' + port;
        var idx = out.toUpperCase().indexOf(needle);
        while (idx !== -1) {
            // Troca só os quatro dígitos hex, preservando endereço,
            // estado e demais campos da linha.
            out = out.substring(0, idx + 1) + '0000' +
                out.substring(idx + 1 + port.length);
            idx = out.toUpperCase().indexOf(needle, idx + 5);
        }
    }
    return maskMarkers(out);
}

function filterNetTcp(text) {
    var lines = text.split('\n');
    var removed = 0;
    for (var i = 0; i < lines.length; i++) {
        var masked = maskNetPorts(lines[i]);
        if (masked !== lines[i]) {
            lines[i] = masked;
            removed++;
        }
    }
    return {
        text: lines.join('\n'),
        changed: removed > 0,
        count: removed,
        label: 'portas Frida neutralizadas'
    };
}

function filterNetUnix(text) {
    var lines = text.split('\n');
    var removed = 0;
    for (var i = 0; i < lines.length; i++) {
        if (matchesHookFramework(lines[i])) {
            lines[i] = maskMarkers(lines[i]);
            removed++;
        }
    }
    return {
        text: lines.join('\n'),
        changed: removed > 0,
        count: removed,
        label: 'sockets de loader/agente neutralizados'
    };
}

// Substitui nome de thread de hook por um nome benigno mais curto/igual
// (o filtro de read/fgets só consegue reescrever para algo menor ou igual).
function filterComm(text) {
    if (matchesHookFramework(text)) {
        var candidates = ['Jit worker', 'pool-1', 'p1', 'x'];
        var replacement = 'x';
        for (var i = 0; i < candidates.length; i++) {
            if (candidates[i].length < text.length) {
                replacement = candidates[i];
                break;
            }
        }
        return {
            text: replacement + '\n',
            changed: true,
            count: 1,
            label: 'nome de thread de hook oculto'
        };
    }
    return { text: text, changed: false, count: 0, label: '' };
}

function filterProc(kind, text) {
    if (kind === 'maps') { return filterMaps(text); }
    if (kind === 'status') { return filterStatus(text); }
    if (kind === 'net') { return filterNetTcp(text); }
    if (kind === 'unix') { return filterNetUnix(text); }
    return filterComm(text);
}

// Reencaixa o conteúdo filtrado no tamanho original.
//
// O offset do arquivo no kernel já avançou com a leitura: devolver menos
// bytes do que o app pediu faz o app perder a diferença e enxergar um
// /proc truncado no meio do registro, o que é um sinal de adulteração.
// O preenchimento usa espaços (não quebras de linha) para não inventar
// linhas em arquivos estruturados.
function padToSize(text, size) {
    var current = strToBytes(text).length;
    if (current >= size) { return null; }
    return text + repeatChar(' ', size - current);
}

// Aplica o filtro em um buffer já preenchido pelo kernel. Devolve true se
// o conteúdo mudou. O tamanho devolvido ao app é sempre preservado.
function filterBuffer(kind, buf, n, label) {
    if (kind === null || n <= 0) { return false; }
    try {
        var orig = buf.readUtf8String(n);
        if (orig === null || orig.length === 0) { return false; }
        var res = filterProc(kind, orig);
        if (!res.changed) { return false; }
        var text = padToSize(res.text, n);
        if (text === null) { return false; }
        buf.writeByteArray(strToBytes(text));
        reportEvidence('neutralizado: ' + kindLabel(kind) + ' em ' + label +
            ' → ' + res.count + ' ' + res.label);
        return true;
    } catch (e) { /* best-effort */ }
    return false;
}

// ----------------------------------------------------------------------
// Rastreio compartilhado de fds/FILE*/DIR*
// ----------------------------------------------------------------------
function lookupFd(fd) {
    if (fd < 0) { return null; }
    return fdKind[fd] || null;
}

// Gate nativo opcional (CModule). O read(2)/pread(2) do processo é o
// caminho mais quente; um callback JS por chamada (mesmo com fast-path)
// custa caro em apps que fazem I/O intenso. O gate compilado consulta
// uma tabela nativa de fds e só chama o JS quando o fd é de /proc.
var nativeReadGate = null;
var nativeGateModules = [];

function nativeTrack(fd, on) {
    if (nativeReadGate === null) { return; }
    try {
        nativeReadGate.setTracked(fd, on ? 1 : 0);
    } catch (e) { /* best-effort */ }
}

function trackFd(fd, kind) {
    if (fd >= 0 && kind !== null && kind !== undefined) {
        fdKind[fd] = kind;
        nativeTrack(fd, true);
    }
}

function untrackFd(fd) {
    if (fdKind[fd] === undefined) { return; }
    delete fdKind[fd];
    nativeTrack(fd, false);
}

function hookProcOpenFamily() {
    var opens = [
        ['open', 0], ['open64', 0], ['openat', 1], ['openat64', 1]
    ];
    opens.forEach(function (item) {
        var name = item[0];
        var pathIndex = item[1];
        try {
            var addr = raspilotFindExport('libc.so', name);
            if (addr === null) { return; }
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    this._kind = null;
                    try {
                        this._kind = classifyProcPath(args[pathIndex].readCString());
                    } catch (e) { /* best-effort */ }
                },
                onLeave: function (retval) {
                    if (this._kind === null) { return; }
                    trackFd(retval.toInt32(), this._kind);
                }
            });
        } catch (e) { /* falha silenciosa — outro hook pode cobrir */ }
    });

    ['fopen', 'fopen64'].forEach(function (name) {
        try {
            var addr = raspilotFindExport('libc.so', name);
            if (addr === null) { return; }
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    this._kind = null;
                    try {
                        this._kind = classifyProcPath(args[0].readCString());
                    } catch (e) { /* best-effort */ }
                },
                onLeave: function (retval) {
                    if (this._kind === null || retval.isNull()) { return; }
                    fpKind[retval.toString()] = this._kind;
                }
            });
        } catch (e) { /* best-effort */ }
    });

    // fdopen herda o kind do fd já rastreado (open/openat/syscall).
    try {
        var fdopenAddr = raspilotFindExport('libc.so', 'fdopen');
        if (fdopenAddr !== null) {
            Interceptor.attach(fdopenAddr, {
                onEnter: function (args) {
                    this._kind = lookupFd(args[0].toInt32());
                },
                onLeave: function (retval) {
                    if (this._kind === null || retval.isNull()) { return; }
                    fpKind[retval.toString()] = this._kind;
                }
            });
        }
    } catch (e) { /* best-effort */ }

    // opendir/readdir: esconde nomes de threads/arquivos de hook em
    // diretórios de /proc. d_name fica no offset 19 em dirent64
    // (arm64/x64); em ABIs 32-bit o hook é omitido para não corromper.
    try {
        var opendirAddr = raspilotFindExport('libc.so', 'opendir');
        if (opendirAddr !== null) {
            Interceptor.attach(opendirAddr, {
                onEnter: function (args) {
                    this._proc = false;
                    try { this._proc = isProcDir(args[0].readCString()); }
                    catch (e) { /* best-effort */ }
                },
                onLeave: function (retval) {
                    if (this._proc && !retval.isNull()) {
                        dirKind[retval.toString()] = true;
                    }
                }
            });
        }
    } catch (e) { /* best-effort */ }

    if (Process.arch === 'arm64' || Process.arch === 'x64') {
        ['readdir', 'readdir64'].forEach(function (name) {
            try {
                var addr = raspilotFindExport('libc.so', name);
                if (addr === null) { return; }
                Interceptor.attach(addr, {
                    onEnter: function (args) {
                        this._tracked = dirKind[args[0].toString()] === true;
                    },
                    onLeave: function (retval) {
                        if (!this._tracked || retval.isNull()) { return; }
                        try {
                            var namePtr = retval.add(19);
                            var entry = namePtr.readCString();
                            if (entry !== null && matchesHookFramework(entry)) {
                                namePtr.writeByteArray(strToBytes(maskMarkers(entry)));
                                reportEvidence('neutralizado: entrada readdir(' + entry + ')');
                            }
                        } catch (e) { /* best-effort */ }
                    }
                });
            } catch (e) { /* best-effort */ }
        });
    }

    try {
        var closedirAddr = raspilotFindExport('libc.so', 'closedir');
        if (closedirAddr !== null) {
            Interceptor.attach(closedirAddr, {
                onEnter: function (args) {
                    try { delete dirKind[args[0].toString()]; }
                    catch (e) { /* best-effort */ }
                }
            });
        }
    } catch (e) { /* best-effort */ }
}

function hookFdAliases() {
    // dup/dup2/dup3/fcntl(F_DUPFD) criam um novo fd para o mesmo arquivo;
    // sem propagar o kind o app escaparia do filtro lendo pelo alias.
    ['dup'].forEach(function (name) {
        try {
            var addr = raspilotFindExport('libc.so', name);
            if (addr === null) { return; }
            Interceptor.attach(addr, {
                onEnter: function (args) { this._old = args[0].toInt32(); },
                onLeave: function (retval) {
                    trackFd(retval.toInt32(), lookupFd(this._old));
                }
            });
        } catch (e) { /* best-effort */ }
    });

    ['dup2', 'dup3'].forEach(function (name) {
        try {
            var addr = raspilotFindExport('libc.so', name);
            if (addr === null) { return; }
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    this._old = args[0].toInt32();
                    this._new = args[1].toInt32();
                    this._kind = lookupFd(this._old);
                },
                onLeave: function (retval) {
                    if (retval.toInt32() < 0) { return; }
                    // Mesmo que dup2 falhe no meio, o alvo só é rastreado
                    // quando o kernel confirma a duplicação.
                    untrackFd(this._new);
                    trackFd(this._new, this._kind);
                }
            });
        } catch (e) { /* best-effort */ }
    });

    try {
        var fcntlAddr = raspilotFindExport('libc.so', 'fcntl');
        if (fcntlAddr !== null) {
            Interceptor.attach(fcntlAddr, {
                onEnter: function (args) {
                    this._old = args[0].toInt32();
                    this._cmd = args[1].toInt32();
                    this._kind = null;
                    // F_DUPFD=0, F_DUPFD_CLOEXEC=1030.
                    if (this._cmd === 0 || this._cmd === 1030) {
                        this._kind = lookupFd(this._old);
                    }
                },
                onLeave: function (retval) {
                    if (this._kind === null) { return; }
                    trackFd(retval.toInt32(), this._kind);
                }
            });
        }
    } catch (e) { /* best-effort */ }
}

// Código C do gate. Usa a instrução de syscall diretamente (não a libc
// syscall()) para não passar pelo gancho de syscall do próprio filtro e
// preserva errno no retorno de erro.
function nativeGateSource() {
    return [
        '#define MAX_FD 65536',
        'static unsigned char tracked[MAX_FD];',
        'extern int *__errno(void);',
        'extern void raspilot_filter_read(int fd, void *buf, long n);',
        'extern void raspilot_filter_pread(int fd, void *buf, long n, long off);',
        '',
        '#if defined(__aarch64__)',
        'static long raspilot_sys_read(int fd, void *buf, unsigned long count) {',
        '    register long x8 __asm__("x8") = 63;',
        '    register long x0 __asm__("x0") = (long) fd;',
        '    register long x1 __asm__("x1") = (long) buf;',
        '    register long x2 __asm__("x2") = (long) count;',
        '    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");',
        '    return x0;',
        '}',
        'static long raspilot_sys_pread(int fd, void *buf, unsigned long count, long offset) {',
        '    register long x8 __asm__("x8") = 67;',
        '    register long x0 __asm__("x0") = (long) fd;',
        '    register long x1 __asm__("x1") = (long) buf;',
        '    register long x2 __asm__("x2") = (long) count;',
        '    register long x3 __asm__("x3") = offset;',
        '    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");',
        '    return x0;',
        '}',
        '#elif defined(__x86_64__)',
        'static long raspilot_sys_read(int fd, void *buf, unsigned long count) {',
        '    long ret;',
        '    __asm__ volatile("syscall" : "=a"(ret) : "a"(0L), "D"(fd), "S"(buf), "d"(count) : "rcx", "r11", "memory");',
        '    return ret;',
        '}',
        'static long raspilot_sys_pread(int fd, void *buf, unsigned long count, long offset) {',
        '    long ret;',
        '    register long r10 __asm__("r10") = offset;',
        '    __asm__ volatile("syscall" : "=a"(ret) : "a"(17L), "D"(fd), "S"(buf), "d"(count), "r"(r10) : "rcx", "r11", "memory");',
        '    return ret;',
        '}',
        '#else',
        '#error unsupported architecture',
        '#endif',
        '',
        'static long raspilot_finish(long ret) {',
        '    if (ret < 0 && ret >= -4095) {',
        '        *__errno() = (int) (-ret);',
        '        return -1;',
        '    }',
        '    return ret;',
        '}',
        'void raspilot_set_tracked(int fd, int on) {',
        '    if (fd >= 0 && fd < MAX_FD) { tracked[fd] = on ? 1 : 0; }',
        '}',
        'long raspilot_read_gate(int fd, void *buf, unsigned long count) {',
        '    if (fd >= 0 && fd < MAX_FD && tracked[fd]) {',
        '        long n = raspilot_finish(raspilot_sys_read(fd, buf, count));',
        '        if (n > 0) { raspilot_filter_read(fd, buf, n); }',
        '        return n;',
        '    }',
        '    return raspilot_finish(raspilot_sys_read(fd, buf, count));',
        '}',
        'long raspilot_pread_gate(int fd, void *buf, unsigned long count, long offset) {',
        '    if (fd >= 0 && fd < MAX_FD && tracked[fd]) {',
        '        long n = raspilot_finish(raspilot_sys_pread(fd, buf, count, offset));',
        '        if (n > 0) { raspilot_filter_pread(fd, buf, n, offset); }',
        '        return n;',
        '    }',
        '    return raspilot_finish(raspilot_sys_pread(fd, buf, count, offset));',
        '}'
    ].join('\n');
}

// Instala o gate nativo somente em 64-bit (arm64/x64), onde o layout de
// long/off_t é estável. Em qualquer falha de compilação/replace o
// chamador cai no fast-path JS, que continua cobrindo todos os fds.
function installNativeReadGate() {
    if (nativeReadGate !== null) { return nativeReadGate; }
    if (typeof CModule === 'undefined') { return null; }
    if (Process.arch !== 'arm64' && Process.arch !== 'x64') { return null; }
    try {
        var readAddr = raspilotFindExport('libc.so', 'read');
        var preadAddr = raspilotFindExport('libc.so', 'pread64');
        if (preadAddr === null) {
            preadAddr = raspilotFindExport('libc.so', 'pread');
        }
        var errnoAddr = raspilotFindExport('libc.so', '__errno');
        if (readAddr === null || errnoAddr === null) { return null; }

        var filterRead = new NativeCallback(function (fd, buf, n) {
            var kind = fdKind[fd];
            if (kind) { filterBuffer(kind, buf, n, 'read()'); }
        }, 'void', ['int', 'pointer', 'long']);
        var filterPread = new NativeCallback(function (fd, buf, n, offset) {
            var kind = fdKind[fd];
            if (kind) { filterBuffer(kind, buf, n, 'pread()'); }
        }, 'void', ['int', 'pointer', 'long', 'long']);

        var cm = new CModule(nativeGateSource(), {
            '__errno': errnoAddr,
            'raspilot_filter_read': filterRead,
            'raspilot_filter_pread': filterPread
        });
        var setTracked = new NativeFunction(
            cm.raspilot_set_tracked, 'void', ['int', 'int']
        );
        nativeGateModules.push(cm);
        nativeGateModules.push(filterRead, filterPread);

        // Semeia a tabela nativa com fds já rastreados antes do gate.
        for (var key in fdKind) {
            if (Object.prototype.hasOwnProperty.call(fdKind, key)) {
                setTracked(parseInt(key, 10), 1);
            }
        }

        Interceptor.replace(readAddr, cm.raspilot_read_gate);
        nativeReadGate = { setTracked: setTracked, read: true, pread: false };
        if (preadAddr !== null &&
                preadAddr.toString() !== readAddr.toString()) {
            try {
                Interceptor.replace(preadAddr, cm.raspilot_pread_gate);
                nativeReadGate.pread = true;
            } catch (e) { /* fallback JS cobre pread */ }
        }
        return nativeReadGate;
    } catch (e) {
        nativeReadGate = null;
        return null;
    }
}

// read() é o caminho mais quente do processo inteiro. Com o gate nativo,
// o JS só é chamado para fds de /proc; sem ele (runtime sem CModule ou
// ABI 32-bit), o fast-path JS mantém apenas duas leituras de tabela no
// enter e retorna imediatamente quando o fd não é de /proc — nenhum parse
// de string, nenhum try/catch e nenhuma alocação nesse caso.
function hookProcReads() {
    var gate = installNativeReadGate();

    if (gate === null || !gate.read) {
        try {
            var readAddr = raspilotFindExport('libc.so', 'read');
            if (readAddr !== null) {
                Interceptor.attach(readAddr, {
                    onEnter: function (args) {
                        this._fd = args[0].toInt32();
                        this._kind = fdKind[this._fd] || null;
                        if (this._kind === null) { return; }
                        this._buf = args[1];
                    },
                    onLeave: function (retval) {
                        if (this._kind === null) { return; }
                        filterBuffer(this._kind, this._buf, retval.toInt32(), 'read()');
                    }
                });
            }
        } catch (e) { /* best-effort */ }
    }

    // pread/pread64: mesma semântica de read, mas com offset explícito.
    if (gate === null || !gate.pread) {
        ['pread', 'pread64'].forEach(function (name) {
            try {
                var addr = raspilotFindExport('libc.so', name);
                if (addr === null) { return; }
                Interceptor.attach(addr, {
                    onEnter: function (args) {
                        var fd = args[0].toInt32();
                        this._kind = fdKind[fd] || null;
                        if (this._kind === null) { return; }
                        this._buf = args[1];
                    },
                    onLeave: function (retval) {
                        if (this._kind === null) { return; }
                        filterBuffer(this._kind, this._buf, retval.toInt32(), name + '()');
                    }
                });
            } catch (e) { /* best-effort */ }
        });
    }

    // readv/preadv: filtra cada iovec separadamente, preservando o
    // comprimento de cada buffer. Fragmentos que cruzam um registro podem
    // não casar, mas o próximo readv continua a partir do offset correto.
    ['readv', 'preadv'].forEach(function (name) {
        try {
            var addr = raspilotFindExport('libc.so', name);
            if (addr === null) { return; }
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    var fd = args[0].toInt32();
                    this._kind = fdKind[fd] || null;
                    if (this._kind === null) { return; }
                    this._iov = args[1];
                    this._iovcnt = Math.min(args[2].toInt32(), 64);
                },
                onLeave: function (retval) {
                    if (this._kind === null || retval.toInt32() <= 0) { return; }
                    var ptrSize = (Process.pointerSize === 8) ? 8 : 4;
                    for (var i = 0; i < this._iovcnt; i++) {
                        try {
                            var base = this._iov.add(i * ptrSize * 2);
                            var buf = base.readPointer();
                            var len = base.add(ptrSize).readUInt();
                            filterBuffer(this._kind, buf, len, name + '()');
                        } catch (e) { /* best-effort */ }
                    }
                }
            });
        } catch (e) { /* best-effort */ }
    });

    try {
        var fgetsAddr = raspilotFindExport('libc.so', 'fgets');
        if (fgetsAddr !== null) {
            Interceptor.attach(fgetsAddr, {
                onEnter: function (args) {
                    this._buf = args[0];
                    this._kind = fpKind[args[2].toString()] || null;
                },
                onLeave: function (retval) {
                    if (this._kind === null || retval.isNull()) { return; }
                    try {
                        var orig = this._buf.readCString();
                        if (orig === null || orig.length === 0) { return; }
                        var res = filterProc(this._kind, orig);
                        if (!res.changed) { return; }
                        var text = padToSize(res.text, strToBytes(orig).length);
                        if (text === null) { return; }
                        this._buf.writeByteArray(strToBytes(text));
                        reportEvidence('neutralizado: ' + kindLabel(this._kind) +
                            ' em fgets() → ' + res.count + ' ' + res.label);
                    } catch (e) { /* best-effort */ }
                }
            });
        }
    } catch (e) { /* best-effort */ }

    // Evita fds obsoletos (reuso de fd após close).
    try {
        var closeAddr = raspilotFindExport('libc.so', 'close');
        if (closeAddr !== null) {
            Interceptor.attach(closeAddr, {
                onEnter: function (args) {
                    try { untrackFd(args[0].toInt32()); }
                    catch (e) { /* best-effort */ }
                }
            });
        }
    } catch (e) { /* best-effort */ }

    try {
        var fcloseAddr = raspilotFindExport('libc.so', 'fclose');
        if (fcloseAddr !== null) {
            Interceptor.attach(fcloseAddr, {
                onEnter: function (args) {
                    try {
                        var key = args[0].toString();
                        if (fpKind[key] !== undefined) { delete fpKind[key]; }
                    } catch (e) { /* best-effort */ }
                }
            });
        }
    } catch (e) { /* best-effort */ }
}

// stat/lstat/newfstatat/statx: o app pode confirmar a existência de um
// path de loader sem abrir o arquivo. Devolve ENOENT para esses paths.
function hookProcStats() {
    var stats = [
        ['stat', 0], ['lstat', 0], ['stat64', 0], ['lstat64', 0],
        ['__statx', 1], ['statx', 1], ['fstatat', 1], ['fstatat64', 1],
        ['newfstatat', 1]
    ];
    stats.forEach(function (item) {
        var name = item[0];
        var pathIndex = item[1];
        try {
            var addr = raspilotFindExport('libc.so', name);
            if (addr === null) { return; }
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    this._block = false;
                    this._path = '';
                    try {
                        this._path = args[pathIndex].readCString();
                        this._block = matchesHookFramework(this._path);
                    } catch (e) { /* best-effort */ }
                },
                onLeave: function (retval) {
                    if (!this._block) { return; }
                    setErrno(2);
                    retval.replace(ptr(-1));
                    reportEvidence('neutralizado: ' + name + '(' + this._path + ') -> ENOENT');
                }
            });
        } catch (e) { /* best-effort */ }
    });
}

function hookThreadNames() {
    try {
        var pthread = raspilotFindExport('libc.so', 'pthread_setname_np');
        if (pthread === null) { return; }
        Interceptor.attach(pthread, {
            onEnter: function (args) {
                try {
                    var name = args[1].readCString();
                    if (matchesHookFramework(name)) {
                        // Nome benigno mais curto que o original (buffer seguro).
                        args[1].writeUtf8String('Jit worker');
                        reportEvidence('neutralizado: pthread_setname_np(' + name + ') oculto');
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { /* best-effort */ }
}

function rewriteReadlinkTarget(buf, n, label) {
    if (n <= 0) { return false; }
    try {
        var orig = buf.readUtf8String(n);
        if (orig === null || orig.length === 0) { return false; }
        if (!matchesHookFramework(orig)) { return false; }
        // maskMarkers preserva o comprimento: o retorno de readlink não
        // muda e o alvo continua sendo um path plausível.
        buf.writeByteArray(strToBytes(maskMarkers(orig)));
        reportEvidence('neutralizado: alvo de ' + label + ' reescrito');
        return true;
    } catch (e) { /* best-effort */ }
    return false;
}

function hookReadlinkFamily() {
    ['readlink', 'readlinkat'].forEach(function (name) {
        try {
            var addr = raspilotFindExport('libc.so', name);
            if (addr === null) { return; }
            var pathIndex = (name === 'readlinkat') ? 1 : 0;
            var bufIndex = (name === 'readlinkat') ? 2 : 1;
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    this._block = false;
                    this._path = '';
                    this._buf = args[bufIndex];
                    try {
                        var path = args[pathIndex].readCString();
                        this._path = path;
                        if (matchesHookFramework(path)) { this._block = true; }
                    } catch (e) { /* best-effort */ }
                },
                onLeave: function (retval) {
                    var n = retval.toInt32();
                    if (this._block) {
                        if (n >= 0 || n === -1) {
                            setErrno(2);
                            retval.replace(ptr(-1));
                            reportEvidence('neutralizado: ' + name + '(' + this._path + ') -> ENOENT');
                        }
                        return;
                    }
                    if (n > 0) {
                        rewriteReadlinkTarget(this._buf, n, name + '(' + this._path + ')');
                    }
                }
            });
        } catch (e) { /* best-effort */ }
    });
}

function hookPtrace() {
    try {
        var addr = raspilotFindExport('libc.so', 'ptrace');
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._traced = false;
                try {
                    if (args[0].toInt32() === 0) { // PTRACE_TRACEME
                        this._traced = true;
                    }
                } catch (e) { /* best-effort */ }
            },
            onLeave: function (retval) {
                if (this._traced) {
                    retval.replace(ptr(0));
                    reportEvidence('neutralizado: ptrace(PTRACE_TRACEME) -> 0');
                }
            }
        });
    } catch (e) { /* best-effort */ }
}

function hookRawSyscall() {
    if (SYSCALL_NR === null) { return; }
    try {
        var addr = raspilotFindExport('libc.so', 'syscall');
        if (addr === null) { return; }
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._nr = args[0].toInt32();
                this._kind = null;
                this._block = false;
                this._path = '';
                this._stat = false;
                try {
                    if (this._nr === SYSCALL_NR.openat || this._nr === SYSCALL_NR.open) {
                        var pathArg = (this._nr === SYSCALL_NR.open) ? args[1] : args[2];
                        this._path = pathArg.readCString();
                        this._kind = classifyProcPath(this._path);
                        this._block = matchesHookFramework(this._path);
                    } else if (this._nr === SYSCALL_NR.read ||
                               this._nr === SYSCALL_NR.pread64) {
                        this._fd = args[1].toInt32();
                        this._buf = args[2];
                        this._kind = fdKind[this._fd] || null;
                    } else if (this._nr === SYSCALL_NR.readv ||
                               this._nr === SYSCALL_NR.preadv) {
                        this._fd = args[1].toInt32();
                        this._iov = args[2];
                        this._iovcnt = Math.min(args[3].toInt32(), 64);
                        this._kind = fdKind[this._fd] || null;
                    } else if (this._nr === SYSCALL_NR.readlinkat) {
                        this._path = args[2].readCString();
                        this._buf = args[3];
                        this._block = matchesHookFramework(this._path);
                    } else if (this._nr === SYSCALL_NR.newfstatat ||
                               this._nr === SYSCALL_NR.statx) {
                        this._path = args[2].readCString();
                        this._stat = true;
                        this._block = matchesHookFramework(this._path);
                    } else if (this._nr === SYSCALL_NR.ptrace) {
                        this._traced = args[1].toInt32() === 0;
                    } else if (this._nr === SYSCALL_NR.close) {
                        untrackFd(args[1].toInt32());
                    }
                } catch (e) { /* best-effort */ }
            },
            onLeave: function (retval) {
                try {
                    if (this._nr === SYSCALL_NR.openat || this._nr === SYSCALL_NR.open) {
                        if (this._block) {
                            setErrno(2);
                            retval.replace(ptr(-1));
                            reportEvidence('neutralizado: syscall(open,' + this._path + ') -> ENOENT');
                        } else if (this._kind !== null) {
                            trackFd(retval.toInt32(), this._kind);
                        }
                    } else if (this._nr === SYSCALL_NR.read ||
                               this._nr === SYSCALL_NR.pread64) {
                        filterBuffer(this._kind, this._buf, retval.toInt32(), 'syscall(read)');
                    } else if (this._nr === SYSCALL_NR.readv ||
                               this._nr === SYSCALL_NR.preadv) {
                        if (this._kind !== null && retval.toInt32() > 0) {
                            var ptrSize = (Process.pointerSize === 8) ? 8 : 4;
                            for (var i = 0; i < this._iovcnt; i++) {
                                var base = this._iov.add(i * ptrSize * 2);
                                filterBuffer(this._kind, base.readPointer(),
                                    base.add(ptrSize).readUInt(), 'syscall(readv)');
                            }
                        }
                    } else if (this._nr === SYSCALL_NR.readlinkat) {
                        var n = retval.toInt32();
                        if (this._block) {
                            setErrno(2);
                            retval.replace(ptr(-1));
                            reportEvidence('neutralizado: syscall(readlinkat,' + this._path + ') -> ENOENT');
                        } else if (n > 0) {
                            rewriteReadlinkTarget(this._buf, n, 'syscall(readlinkat)');
                        }
                    } else if (this._stat && this._block) {
                        setErrno(2);
                        retval.replace(ptr(-1));
                        reportEvidence('neutralizado: syscall(stat,' + this._path + ') -> ENOENT');
                    } else if (this._nr === SYSCALL_NR.ptrace && this._traced) {
                        retval.replace(ptr(0));
                        reportEvidence('neutralizado: syscall(ptrace) -> 0');
                    }
                } catch (e) { /* best-effort */ }
            }
        });
    } catch (e) { /* best-effort */ }
}

function main() {
    hookProcOpenFamily();
    hookFdAliases();
    hookProcReads();
    hookProcStats();
    hookReadlinkFamily();
    hookPtrace();
    hookRawSyscall();
    hookThreadNames();
    report('proc_filter.js carregado');
}

main();
