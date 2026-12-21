'use strict';
// Node smoke harness for Frida scripts. Loads a rendered script in a VM
// context with a generic Java/Interceptor/Process stub and fails on any
// uncaught exception. No timers run (callbacks are queued only), so the
// process exits immediately after evaluation.

const fs = require('fs');
const vm = require('vm');

const scriptPath = process.argv[2];
if (!scriptPath) {
    console.error('usage: node js_harness.js <script.js>');
    process.exit(2);
}
const source = fs.readFileSync(scriptPath, 'utf8');

const sent = [];
const timers = [];
const hooks = [];

function makePtr(value) {
    const num = Number(value || 0);
    return {
        value: num,
        toInt32() { return num | 0; },
        toUInt32() { return num >>> 0; },
        add(x) { return makePtr(num + Number(x || 0)); },
        sub(x) { return makePtr(num - Number(x || 0)); },
        and(x) { return makePtr(num & Number(x || 0)); },
        or(x) { return makePtr(num | Number(x || 0)); },
        isNull() { return num === 0; },
        equals(x) { return num === Number(x && x.value !== undefined ? x.value : x); },
        readCString() { return ''; },
        readUtf8String() { return ''; },
        readByteArray() { return new Uint8Array(0); },
        writeByteArray() {},
        writeUtf8String() {},
        toString() { return '0x' + num.toString(16); },
    };
}

function makeMethod(name) {
    const self = function () { return makeAny(); };
    self.__name = name || 'method';
    self.overload = function () { return self; };
    self.overloads = [self];
    self.implementation = null;
    self.value = undefined;
    self.call = function () { return makeAny(); };
    self.apply = function () { return makeAny(); };
    self.$new = function () { return makeAny(); };
    return self;
}

function makeAny() {
    const methods = {};
    return new Proxy(function () {}, {
        get(_target, prop) {
            if (prop === Symbol.toPrimitive) return () => '';
            if (prop === 'toString') return () => '';
            if (prop === 'valueOf') return () => 0;
            if (prop === 'then') return undefined;
            if (prop === 'length') return 0;
            if (prop === 'overloads') return [makeMethod(String(prop))];
            if (prop === 'overload') return () => makeMethod(String(prop));
            if (prop === '$new') return () => makeAny();
            if (prop === 'implementation') return null;
            if (prop === 'value') return makeAny();
            if (prop === 'size' || prop === 'getPinCount') return () => 0;
            if (prop === 'get' || prop === 'getPackageInfo' || prop === 'check') return () => makeAny();
            if (prop === 'hasMoreElements') return () => false;
            if (prop === 'iterator') return () => makeAny();
            if (!(prop in methods)) methods[prop] = makeMethod(String(prop));
            return methods[prop];
        },
        set(_target, prop, value) {
            methods[prop] = value;
            return true;
        },
        apply() { return makeAny(); },
        construct() { return makeAny(); },
    });
}

function makeJavaClass() {
    const cls = makeAny();
    return cls;
}

const Java = {
    available: true,
    androidVersion: '14',
    perform(fn) { if (typeof fn === 'function') fn(); },
    performNow(fn) { if (typeof fn === 'function') fn(); },
    defer(fn) { return fn; },
    use(name) { return makeJavaClass(name); },
    cast() { return makeAny(); },
    retain() {},
    release() {},
    array() { return []; },
    enumerateMethods(specs, callbacks) {
        if (!Array.isArray(specs)) return;
        for (const spec of specs) {
            if (typeof spec === 'string' && spec.indexOf('!') === -1) {
                throw new Error('Invalid method query: ' + spec);
            }
        }
        if (callbacks && typeof callbacks.onComplete === 'function') {
            callbacks.onComplete();
        }
    },
    enumerateLoadedClasses(callbacks) {
        if (callbacks && typeof callbacks.onComplete === 'function') {
            callbacks.onComplete(0);
        }
    },
    choose() {},
    registerClass(def) { return makeAny(); },
    classFactory: { use(name) { return makeAny(); }, loader: makeAny() },
};

const sandbox = {
    console,
    send(payload, data) {
        sent.push({ payload, data });
    },
    recv() {},
    rpc: { exports: {} },
    Java,
    Process: {
        arch: 'arm64',
        platform: 'linux',
        pointerSize: 8,
        pageSize: 4096,
        enumerateModules() { return []; },
        enumerateRanges() { return []; },
        getModuleByName() { return null; },
        findModuleByName() { return null; },
        getRangeByAddress() { return null; },
        getModuleByAddress() { return null; },
        id: 1234,
    },
    Module: {
        findGlobalExportByName() { return null; },
        findExportByName() { return null; },
        getGlobalExportByName() { return null; },
        getExportByName() { return null; },
        enumerateImports() { return []; },
        enumerateExports() { return []; },
        enumerateSymbols() { return []; },
        load() { return null; },
    },
    Interceptor: {
        attach(target, callbacks) {
            hooks.push({ target, callbacks });
            return { detach() {} };
        },
        replace(target, replacement) {
            hooks.push({ target, replacement });
            return { detach() {} };
        },
        replaceFast() { return { detach() {} }; },
        revert() {},
        flush() {},
    },
    Memory: {
        scan() {},
        scanSync() { return []; },
        allocate() { return makePtr(0x1000); },
        protect() { return true; },
        patchCode() {},
        readByteArray() { return new Uint8Array(0); },
        writeByteArray() {},
    },
    NativeFunction: function () { return function () { return makePtr(0); }; },
    NativeCallback: function (fn) { return fn; },
    SystemFunction: function () { return function () { return 0; }; },
    CModule: undefined,
    ptr: makePtr,
    NULL: makePtr(0),
    int64(v) { return Number(v || 0); },
    uint64(v) { return Number(v || 0); },
    hexdump() { return ''; },
    Thread: { backtrace() { return []; }, sleep() {} },
    Backtracer: { ACCURATE: 1, FUZZY: 2 },
    Exception: { new: function () { return makeAny(); } },
    File: { readAllText() { return ''; }, writeAllText() {} },
    setTimeout(fn, ms, ...args) { timers.push({ fn, ms, args }); return timers.length; },
    clearTimeout() {},
    setInterval(fn, ms, ...args) { timers.push({ fn, ms, args }); return timers.length; },
    clearInterval() {},
    setImmediate(fn, ...args) { timers.push({ fn, ms: 0, args }); return timers.length; },
    clearImmediate() {},
    Promise,
    Object,
    Array,
    String,
    Number,
    Boolean,
    JSON,
    Math,
    Date,
    RegExp,
    Error,
    TypeError,
    RangeError,
    Uint8Array,
    Int32Array,
    ArrayBuffer,
    parseInt,
    parseFloat,
    isNaN,
    encodeURIComponent,
    decodeURIComponent,
    escape,
    unescape,
    raspilotApplyJavaCacheDir() { return false; },
    raspilotCallerIsAppCode() { return true; },
    raspilotFindExport() { return null; },
    raspilotPerformJava(fn) {
        if (typeof fn === 'function') { return fn(); }
        return false;
    },
    raspilotPerformJavaOnMain(fn) {
        if (typeof fn === 'function') { return fn(); }
        return false;
    },
    raspilotDeferJava(fn) {
        if (typeof fn === 'function') { return fn(); }
        return false;
    },
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;
sandbox.window = sandbox;

const context = vm.createContext(sandbox);
try {
    vm.runInContext(source, context, { filename: scriptPath, timeout: 10000 });
} catch (error) {
    console.error('LOAD_FAILED: ' + (error && error.stack ? error.stack : String(error)));
    process.exit(1);
}
console.log(JSON.stringify({ ok: true, sent: sent.length, timers: timers.length, hooks: hooks.length }));
