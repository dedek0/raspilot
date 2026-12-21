// RASPilot — probe/bypass de proxy/VPN.
//
// Modo "probe": o app enxerga um proxy HTTP e uma VPN.
// Modo "bypass": os mesmos canais sao ocultados.
// Modo "observe": apenas registra as consultas.
//
// Placeholders substituidos por script_loader: __RASPILOT_PROXY_MODE__.
'use strict';

(function () {
    var MODE = __RASPILOT_PROXY_MODE__;
    var PROBE_HOST = '127.0.0.1';
    var PROBE_PORT = 8888;
    var PROBE_VALUE = PROBE_HOST + ':' + PROBE_PORT;
    var seen = {};

    function sendEvent(kind, channel, method, detail) {
        try {
            send({
                type: 'proxy-detection',
                kind: kind,
                channel: channel,
                method: String(method || ''),
                detail: String(detail || '')
            });
        } catch (error) {
            // A evidencia nunca pode derrubar o agente.
        }
    }

    function note(message) {
        try {
            send({ type: 'proxy-note', message: String(message || '') });
        } catch (error) {
        }
    }

    function isProxyKey(key) {
        return String(key || '').toLowerCase().indexOf('proxy') >= 0;
    }

    function probeValue(key) {
        var lowered = String(key || '').toLowerCase();
        if (lowered === 'http.proxyhost' || lowered === 'https.proxyhost'
                || lowered === 'socksproxyhost') {
            return PROBE_HOST;
        }
        if (lowered === 'http.proxyport' || lowered === 'https.proxyport'
                || lowered === 'socksproxyport') {
            return String(PROBE_PORT);
        }
        if (lowered === 'java.net.usesystemproxies') {
            return 'true';
        }
        if (lowered === 'http.nonproxyhosts') {
            return '';
        }
        return null;
    }

    function hasRealValue(value) {
        return value !== null && value !== undefined && String(value) !== '';
    }

    function hasRealProxyList(list) {
        try {
            if (!list) { return false; }
            var size = (typeof list.size === 'function') ? list.size()
                : (list.length || 0);
            if (size <= 0) { return false; }
            for (var i = 0; i < size; i++) {
                var item = (typeof list.get === 'function')
                    ? list.get(i) : list[i];
                if (!item) { continue; }
                try {
                    var kind = String(item.type());
                    if (kind.indexOf('DIRECT') === -1) { return true; }
                } catch (e) {
                    return true;
                }
            }
            return false;
        } catch (error) {
            return false;
        }
    }

    function emitOnce(kind, channel, method, detail) {
        var key = kind + '|' + channel + '|' + method + '|' + detail;
        if (seen[key]) {
            return;
        }
        seen[key] = true;
        sendEvent(kind, channel, method, detail);
    }

    function findExport(moduleName, exportName) {
        try {
            if (typeof raspilotFindExport === 'function') {
                return raspilotFindExport(moduleName, exportName);
            }
        } catch (error) {
        }
        try {
            if (typeof Module !== 'undefined'
                    && typeof Module.findGlobalExportByName === 'function') {
                return Module.findGlobalExportByName(exportName);
            }
        } catch (error) {
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Camada nativa: getifaddrs e /proc/net/route.
    //
    // Apps que não confiam só nas APIs Java também procuram a VPN na
    // lista de interfaces e na rota default. A observação é a mesma dos
    // demais canais; em bypass, o nome da interface em getifaddrs é
    // trocado por um benigno de mesmo tamanho (deteccao nativa de rota
    // fica observada, sem reescrever a tabela do kernel).
    // ------------------------------------------------------------------
    var VPN_IFACE = /^(tun|tap|ppp|wg|utun|ipsec)/i;

    function isVpnInterface(name) {
        try {
            return !!name && VPN_IFACE.test(String(name));
        } catch (error) {
            return false;
        }
    }

    function benignIfName(name) {
        var value = String(name || '');
        if (value.length >= 4) { return 'eth0'; }
        if (value.length === 3) { return 'eth'; }
        if (value.length >= 2) { return 'x'; }
        return 'e';
    }

    function hookGetifaddrs() {
        if (typeof Interceptor === 'undefined' || typeof Process === 'undefined') {
            return;
        }
        var address = findExport('libc.so', 'getifaddrs');
        if (address === null) { return; }
        try {
            Interceptor.attach(address, {
                onEnter: function (args) {
                    this._out = args[0];
                },
                onLeave: function (retval) {
                    if (retval.toInt32() !== 0) { return; }
                    try {
                        var node = this._out.readPointer();
                        var pointerSize = Process.pointerSize;
                        for (var i = 0; i < 64 && !node.isNull(); i++) {
                            var namePtr = node.add(pointerSize).readPointer();
                            var name = namePtr.isNull()
                                ? '' : namePtr.readCString();
                            if (isVpnInterface(name)) {
                                emitOnce('query', 'vpn', 'getifaddrs', name);
                                if (MODE === 'bypass') {
                                    var benign = benignIfName(name);
                                    namePtr.writeUtf8String(benign);
                                    emitOnce('mask', 'vpn', 'getifaddrs',
                                        name + '->' + benign);
                                }
                            }
                            node = node.readPointer();
                        }
                    } catch (error) {
                    }
                }
            });
        } catch (error) {
            note('getifaddrs: ' + error);
        }
    }

    function inspectRoute(text) {
        var lines = String(text || '').split('\n');
        for (var i = 1; i < lines.length; i++) {
            var fields = lines[i].trim().split(/\s+/);
            if (fields.length < 8) { continue; }
            // iface destination gateway flags ...
            if (fields[1] === '00000000' && isVpnInterface(fields[0])) {
                emitOnce('query', 'vpn', '/proc/net/route', fields[0]);
            }
        }
    }

    function isRoutePath(path) {
        try {
            return String(path || '').indexOf('/proc/net/route') !== -1;
        } catch (error) {
            return false;
        }
    }

    function hookRouteReads() {
        if (typeof Interceptor === 'undefined') { return; }
        var routeFds = {};

        [
            ['open', 0], ['open64', 0], ['openat', 1], ['openat64', 1]
        ].forEach(function (item) {
            try {
                var address = findExport('libc.so', item[0]);
                if (address === null) { return; }
                Interceptor.attach(address, {
                    onEnter: function (args) {
                        this._route = false;
                        try {
                            this._route = isRoutePath(
                                args[item[1]].readCString()
                            );
                        } catch (error) {
                        }
                    },
                    onLeave: function (retval) {
                        var fd = retval.toInt32();
                        if (!this._route || fd < 0) { return; }
                        routeFds[fd] = true;
                    }
                });
            } catch (error) {
            }
        });

        ['read', 'pread', 'pread64'].forEach(function (name) {
            try {
                var address = findExport('libc.so', name);
                if (address === null) { return; }
                Interceptor.attach(address, {
                    onEnter: function (args) {
                        this._fd = args[0].toInt32();
                        this._tracked = routeFds[this._fd] === true;
                        this._buf = args[1];
                    },
                    onLeave: function (retval) {
                        if (!this._tracked) { return; }
                        var size = retval.toInt32();
                        if (size <= 0) { return; }
                        try {
                            inspectRoute(this._buf.readUtf8String(size));
                        } catch (error) {
                        }
                    }
                });
            } catch (error) {
            }
        });

        try {
            var closeAddress = findExport('libc.so', 'close');
            if (closeAddress !== null) {
                Interceptor.attach(closeAddress, {
                    onEnter: function (args) {
                        delete routeFds[args[0].toInt32()];
                    }
                });
            }
        } catch (error) {
        }
    }

    hookGetifaddrs();
    hookRouteReads();

    if (typeof Java === 'undefined' || !Java.available) {
        note('Java bridge indisponivel; camada de proxy/VPN nao instalada');
        return;
    }

    Java.perform(function () {
        try {
            var SystemSetup = Java.use('java.lang.System');
            if (MODE === 'probe') {
                SystemSetup.setProperty('http.proxyHost', PROBE_HOST);
                SystemSetup.setProperty('http.proxyPort', String(PROBE_PORT));
                SystemSetup.setProperty('https.proxyHost', PROBE_HOST);
                SystemSetup.setProperty('https.proxyPort', String(PROBE_PORT));
                SystemSetup.setProperty('java.net.useSystemProxies', 'true');
            } else if (MODE === 'bypass') {
                SystemSetup.clearProperty('http.proxyHost');
                SystemSetup.clearProperty('http.proxyPort');
                SystemSetup.clearProperty('https.proxyHost');
                SystemSetup.clearProperty('https.proxyPort');
                SystemSetup.clearProperty('socksProxyHost');
                SystemSetup.clearProperty('socksProxyPort');
                SystemSetup.setProperty('java.net.useSystemProxies', 'false');
            }
        } catch (error) {
            note('System.setProperty: ' + error);
        }
        try {
            var System = Java.use('java.lang.System');
            var originalGetProperty = System.getProperty.overload(
                'java.lang.String'
            );
            System.getProperty.overload('java.lang.String').implementation =
                function (key) {
                    if (!isProxyKey(key)) {
                        return originalGetProperty.call(this, key);
                    }
                    emitOnce('query', 'proxy', 'System.getProperty', key);
                    if (MODE === 'probe') {
                        var value = probeValue(key);
                        if (value !== null) {
                            emitOnce('spoof', 'proxy',
                                'System.getProperty', key + '=' + value);
                            return value;
                        }
                        return originalGetProperty.call(this, key);
                    }
                    if (MODE === 'bypass') {
                        var original = originalGetProperty.call(this, key);
                        if (!hasRealValue(original)) { return original; }
                        emitOnce('mask', 'proxy',
                            'System.getProperty', key);
                        return null;
                    }
                    return originalGetProperty.call(this, key);
                };
        } catch (error) {
            note('System.getProperty: ' + error);
        }

        // Variáveis de ambiente são outra fonte usada por apps e por
        // bibliotecas para descobrir proxy. Em bypass, só as chaves de
        // proxy/VPN ficam invisíveis; o restante do ambiente é preservado.
        try {
            var SystemEnv = Java.use('java.lang.System');
            var originalGetenv = SystemEnv.getenv.overload('java.lang.String');
            SystemEnv.getenv.overload('java.lang.String').implementation =
                function (key) {
                    var lowered = String(key || '').toLowerCase();
                    var isProxyEnv = lowered === 'http_proxy'
                        || lowered === 'https_proxy'
                        || lowered === 'all_proxy'
                        || lowered === 'no_proxy'
                        || lowered === 'http_proxy_user'
                        || lowered === 'http_proxy_pass';
                    if (!isProxyEnv) {
                        return originalGetenv.call(this, key);
                    }
                    emitOnce('query', 'proxy', 'System.getenv', key);
                    if (MODE === 'probe') {
                        if (lowered === 'no_proxy') {
                            return '';
                        }
                        var fake = 'http://' + PROBE_HOST + ':' + PROBE_PORT;
                        emitOnce('spoof', 'proxy', 'System.getenv',
                            key + '=' + fake);
                        return fake;
                    }
                    if (MODE === 'bypass') {
                        var envValue = originalGetenv.call(this, key);
                        if (!hasRealValue(envValue)) { return envValue; }
                        emitOnce('mask', 'proxy', 'System.getenv', key);
                        return null;
                    }
                    return originalGetenv.call(this, key);
                };
        } catch (error) {
            note('System.getenv: ' + error);
        }

        try {
            var ProxySelector = Java.use('java.net.ProxySelector');
            var Collections = Java.use('java.util.Collections');
            var Proxy = Java.use('java.net.Proxy');
            var selectHooked = {};

            function hookConcreteSelector(selector) {
                if (!selector) { return; }
                var cls;
                try { cls = selector.getClass(); } catch (e) { return; }
                if (!cls) { return; }
                var name = String(cls.getName());
                if (selectHooked[name]) { return; }
                selectHooked[name] = true;
                try {
                    var concrete = Java.use(name);
                    var originalSelect = concrete.select.overload(
                        'java.net.URI'
                    );
                    concrete.select.overload('java.net.URI').implementation =
                        function (uri) {
                            emitOnce('query', 'proxy',
                                'ProxySelector.select', String(uri));
                            if (MODE === 'probe') {
                                emitOnce('spoof', 'proxy',
                                    'ProxySelector.select', PROBE_VALUE);
                                return originalSelect.call(this, uri);
                            }
                            var original = originalSelect.call(this, uri);
                            if (MODE === 'bypass') {
                                if (!hasRealProxyList(original)) {
                                    return original;
                                }
                                emitOnce('mask', 'proxy',
                                    'ProxySelector.select', 'NO_PROXY');
                                return Collections.singletonList(
                                    Proxy.NO_PROXY.value
                                );
                            }
                            return original;
                        };
                } catch (error) {
                    note('ProxySelector.select(' + name + '): ' + error);
                }
            }

            try {
                var initialSelector = ProxySelector.getDefault.overload()
                    .call(ProxySelector);
                hookConcreteSelector(initialSelector);
            } catch (error) { /* sem default */ }
            try {
                var getDefault = ProxySelector.getDefault.overload();
                var originalGetDefault = getDefault;
                getDefault.implementation = function () {
                    var result = originalGetDefault.call(this);
                    hookConcreteSelector(result);
                    return result;
                };
            } catch (error) { /* sem getDefault */ }
            try {
                var setDefault = ProxySelector.setDefault.overload(
                    'java.net.ProxySelector'
                );
                var originalSetDefault = setDefault;
                setDefault.implementation = function (selector) {
                    hookConcreteSelector(selector);
                    return originalSetDefault.call(this, selector);
                };
            } catch (error) { /* sem setDefault */ }
        } catch (error) {
            note('ProxySelector.select: ' + error);
        }

        try {
            var AndroidProxy = Java.use('android.net.Proxy');
            var originalHost = AndroidProxy.getDefaultHost.overload();
            AndroidProxy.getDefaultHost.overload().implementation =
                function () {
                    emitOnce('query', 'proxy', 'Proxy.getDefaultHost', '');
                    if (MODE === 'probe') {
                        emitOnce('spoof', 'proxy',
                            'Proxy.getDefaultHost', PROBE_HOST);
                        return PROBE_HOST;
                    }
                    if (MODE === 'bypass') {
                        var original = originalHost.call(this);
                        if (!hasRealValue(original)) { return original; }
                        emitOnce('mask', 'proxy',
                            'Proxy.getDefaultHost', 'null');
                        return null;
                    }
                    return originalHost.call(this);
                };
            var originalPort = AndroidProxy.getDefaultPort.overload();
            AndroidProxy.getDefaultPort.overload().implementation =
                function () {
                    emitOnce('query', 'proxy', 'Proxy.getDefaultPort', '');
                    if (MODE === 'probe') {
                        emitOnce('spoof', 'proxy',
                            'Proxy.getDefaultPort', String(PROBE_PORT));
                        return PROBE_PORT;
                    }
                    if (MODE === 'bypass') {
                        var original = originalPort.call(this);
                        if (!(Number(original) > 0)) { return original; }
                        emitOnce('mask', 'proxy',
                            'Proxy.getDefaultPort', '-1');
                        return -1;
                    }
                    return originalPort.call(this);
                };
        } catch (error) {
            note('android.net.Proxy: ' + error);
        }

        try {
            var LinkProperties = Java.use('android.net.LinkProperties');
            var originalProxy = LinkProperties.getHttpProxy.overload();
            LinkProperties.getHttpProxy.overload().implementation =
                function () {
                    emitOnce('query', 'proxy',
                        'LinkProperties.getHttpProxy', '');
                    if (MODE === 'bypass') {
                        var original = originalProxy.call(this);
                        if (!original) { return original; }
                        emitOnce('mask', 'proxy',
                            'LinkProperties.getHttpProxy', 'null');
                        return null;
                    }
                    return originalProxy.call(this);
                };
            var originalProxyPort =
                LinkProperties.getHttpProxyPort.overload();
            LinkProperties.getHttpProxyPort.overload().implementation =
                function () {
                    emitOnce('query', 'proxy',
                        'LinkProperties.getHttpProxyPort', '');
                    if (MODE === 'probe') {
                        emitOnce('spoof', 'proxy',
                            'LinkProperties.getHttpProxyPort',
                            String(PROBE_PORT));
                        return PROBE_PORT;
                    }
                    if (MODE === 'bypass') {
                        var original = originalProxyPort.call(this);
                        if (!(Number(original) > 0)) { return original; }
                        emitOnce('mask', 'proxy',
                            'LinkProperties.getHttpProxyPort', '-1');
                        return -1;
                    }
                    return originalProxyPort.call(this);
                };
        } catch (error) {
            note('LinkProperties: ' + error);
        }

        try {
            var Capabilities = Java.use('android.net.NetworkCapabilities');
            var TRANSPORT_VPN = 4;
            try {
                if (Capabilities.TRANSPORT_VPN !== undefined) {
                    TRANSPORT_VPN = Capabilities.TRANSPORT_VPN.value !== undefined
                        ? Capabilities.TRANSPORT_VPN.value
                        : Capabilities.TRANSPORT_VPN;
                }
            } catch (e) { /* fallback: constante publica android 5+ */ }
            var originalTransport = Capabilities.hasTransport.overload('int');
            Capabilities.hasTransport.overload('int').implementation =
                function (transport) {
                    if (transport !== TRANSPORT_VPN) {
                        return originalTransport.call(this, transport);
                    }
                    emitOnce('query', 'vpn',
                        'NetworkCapabilities.hasTransport', 'TRANSPORT_VPN');
                    if (MODE === 'probe') {
                        emitOnce('spoof', 'vpn',
                            'NetworkCapabilities.hasTransport',
                            'TRANSPORT_VPN=true');
                        return true;
                    }
                    if (MODE === 'bypass') {
                        var original = originalTransport.call(
                            this, transport
                        );
                        if (!original) { return original; }
                        emitOnce('mask', 'vpn',
                            'NetworkCapabilities.hasTransport',
                            'TRANSPORT_VPN=false');
                        return false;
                    }
                    return originalTransport.call(this, transport);
                };
        } catch (error) {
            note('NetworkCapabilities: ' + error);
        }

        function hookSettings(className) {
            try {
                var Settings = Java.use(className);
                var original = Settings.getString.overload(
                    'android.content.ContentResolver', 'java.lang.String'
                );
                Settings.getString.overload(
                    'android.content.ContentResolver', 'java.lang.String'
                ).implementation = function (resolver, key) {
                    if (!isProxyKey(key)) {
                        return original.call(this, resolver, key);
                    }
                    emitOnce('query', 'proxy',
                        className + '.getString', key);
                    if (MODE === 'probe') {
                        emitOnce('spoof', 'proxy',
                            className + '.getString', key + '=' + PROBE_VALUE);
                        return PROBE_VALUE;
                    }
                    if (MODE === 'bypass') {
                        var originalValue = original.call(this, resolver, key);
                        if (!hasRealValue(originalValue)) {
                            return originalValue;
                        }
                        emitOnce('mask', 'proxy',
                            className + '.getString', key);
                        return null;
                    }
                    return original.call(this, resolver, key);
                };
            } catch (error) {
                note(className + ': ' + error);
            }
        }

        hookSettings('android.provider.Settings$Global');
        hookSettings('android.provider.Settings$Secure');

        try {
            var NetworkInterface = Java.use('java.net.NetworkInterface');
            var Collections2 = Java.use('java.util.Collections');
            var ArrayList = Java.use('java.util.ArrayList');
            var originalInterfaces =
                NetworkInterface.getNetworkInterfaces.overload();
            NetworkInterface.getNetworkInterfaces.overload().implementation =
                function () {
                    var enumeration = originalInterfaces.call(this);
                    if (!enumeration || MODE !== 'bypass') {
                        return enumeration;
                    }
                    var kept = ArrayList.$new();
                    var filtered = false;
                    while (enumeration.hasMoreElements()) {
                        var network = enumeration.nextElement();
                        var name = network.getName().toLowerCase();
                        var vpn = name.indexOf('tun') === 0
                            || name.indexOf('tap') === 0
                            || name.indexOf('ppp') === 0
                            || name.indexOf('wg') === 0
                            || name.indexOf('utun') === 0;
                        if (vpn) {
                            emitOnce('query', 'vpn',
                                'NetworkInterface.getNetworkInterfaces',
                                network.getName());
                            filtered = true;
                        } else {
                            kept.add(network);
                        }
                    }
                    if (filtered) {
                        emitOnce('mask', 'vpn',
                            'NetworkInterface.getNetworkInterfaces',
                            'interfaces VPN filtradas');
                    }
                    return Collections2.enumeration(kept);
                };
        } catch (error) {
            note('NetworkInterface: ' + error);
        }

        try {
            var VpnService = Java.use('android.net.VpnService');
            var originalPrepare = VpnService.prepare.overload(
                'android.content.Context'
            );
            VpnService.prepare.overload(
                'android.content.Context'
            ).implementation = function (context) {
                emitOnce('query', 'vpn', 'VpnService.prepare', '');
                if (MODE === 'bypass') {
                    var original = originalPrepare.call(this, context);
                    if (!original) { return original; }
                    emitOnce('mask', 'vpn', 'VpnService.prepare', 'null');
                    return null;
                }
                return originalPrepare.call(this, context);
            };
        } catch (error) {
            note('VpnService.prepare: ' + error);
        }

        note('camada instalada em modo ' + MODE);
    });
})();
