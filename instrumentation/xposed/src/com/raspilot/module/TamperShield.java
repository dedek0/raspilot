package com.raspilot.module;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;

/**
 * Camada de anti-tampering.
 *
 * A camada so trata leituras de assinatura: uma chamada generica como
 * {@code getPackageInfo(pkg, 0)} continua intocada e nao gera evidencia.
 * No modo observe, registra quando o app pede assinaturas; no modo
 * bypass, devolve uma assinatura diferente e faz {@code checkSignatures}
 * falhar, sem reinstalar o APK. O app que checa a integridade e reage a
 * essa divergencia derruba o processo; o app que continua vivo e
 * utilizavel nao bloqueia a alteracao.
 */
public final class TamperShield {

    /** Assinatura sintetica; o conteudo so precisa ser estavel e diferente. */
    private static final byte[] FAKE_SIGNATURE = {
            0x52, 0x41, 0x53, 0x50, 0x69, 0x6c, 0x6f, 0x74,
    };

    /** Codigo de SIGNATURE_MISMATCH do PackageManager. */
    private static final int SIGNATURE_MISMATCH = -3;

    /** Flags que fazem o PackageManager carregar dados de assinatura. */
    private static final long GET_SIGNATURES = 0x00000040L;
    private static final long GET_SIGNING_CERTIFICATES = 0x08000000L;

    /** Metodos que podem devolver PackageInfo/assinaturas. */
    private static final String[] SIGNATURE_METHODS = {
            "getPackageInfo",
            "getPackageInfoAsUser",
            "getPackageArchiveInfo",
            "getInstalledPackages",
            "getInstalledApplications",
    };

    private TamperShield() {
    }

    /**
     * Instala os hooks da camada de integridade.
     *
     * @param config Configuracao efetiva do modulo.
     * @param classLoader Class loader do processo alvo.
     */
    public static void install(RaspilotConfig config, ClassLoader classLoader) {
        final boolean bypass = config.tamperBypass();
        final String target = config.targetPackage;
        int installed = hookPackageInfo(bypass, target);
        installed += hookCheckSignatures(bypass, target);
        // A sonda so existe quando pelo menos um hook foi realmente
        // instalado. Sem isso, "probe-installed" viraria uma promessa
        // vazia e a fase de tamper poderia ser tratada como exercitada.
        if (installed > 0) {
            Evidence.emit("probe", "tamper", "probe-installed",
                    "hook-installed:" + installed);
        } else {
            Evidence.error("tamper.install", "nenhum hook de assinatura ativo");
        }
    }

    private static boolean isTarget(String pkg, String target) {
        if (pkg == null) {
            return false;
        }
        if (target == null || target.length() == 0) {
            return true;
        }
        return target.equals(pkg);
    }

    private static Signature fakeSignature() {
        try {
            return new Signature(FAKE_SIGNATURE);
        } catch (Throwable error) {
            Evidence.error("tamper.Signature", error);
            return null;
        }
    }

    /**
     * Le um argumento de flags, aceitando int e PackageInfoFlags (API 33).
     *
     * @param arg Argumento do metodo hookado.
     * @return Valor das flags ou -1 quando o argumento nao e flags.
     */
    private static long flagsOf(Object arg) {
        if (arg instanceof Integer) {
            return ((Integer) arg).longValue();
        }
        if (arg instanceof Long) {
            return (Long) arg;
        }
        if (arg == null) {
            return -1L;
        }
        try {
            Method getValue = arg.getClass().getMethod("getValue");
            Object value = getValue.invoke(arg);
            if (value instanceof Number) {
                return ((Number) value).longValue();
            }
        } catch (Throwable ignored) {
            // O argumento nao e PackageInfoFlags.
        }
        return -1L;
    }

    private static boolean requestsSignatures(Object[] args) {
        if (args == null) {
            return false;
        }
        for (Object arg : args) {
            long flags = flagsOf(arg);
            if (flags < 0) {
                continue;
            }
            if ((flags & GET_SIGNATURES) != 0
                    || (flags & GET_SIGNING_CERTIFICATES) != 0) {
                return true;
            }
        }
        return false;
    }

    private static String stringArg(Object[] args, int index) {
        if (args == null || index < 0 || index >= args.length) {
            return null;
        }
        Object value = args[index];
        return value == null ? null : String.valueOf(value);
    }

    private static String packageNameOf(Object item) {
        if (item instanceof PackageInfo) {
            return ((PackageInfo) item).packageName;
        }
        if (item instanceof ApplicationInfo) {
            return ((ApplicationInfo) item).packageName;
        }
        return null;
    }

    private static boolean hasSignatures(PackageInfo info) {
        try {
            return info != null && info.signatures != null
                    && info.signatures.length > 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Mantem {@code signingInfo} coerente com a assinatura sintetica.
     *
     * A API publica de SigningInfo nao oferece construtor a partir de um
     * Signature[]; anular o campo evita que o app receba o certificado
     * original junto com signatures falsas.
     *
     * @param info PackageInfo alterado.
     */
    private static void clearSigningInfo(PackageInfo info) {
        try {
            Field field = PackageInfo.class.getField("signingInfo");
            field.set(info, null);
        } catch (Throwable ignored) {
            // Campo ausente antes da API 28.
        }
    }

    /**
     * Registra a leitura e substitui as assinaturas quando em bypass.
     *
     * @param info PackageInfo do pacote alvo.
     * @param api Metodo que devolveu o PackageInfo.
     * @param bypass True no modo bypass.
     */
    private static void applySignatureRead(PackageInfo info, String api,
                                           boolean bypass) {
        Evidence.emit(bypass ? "neutralize" : "observe", "tamper",
                "signature-read:" + api, info.packageName);
        if (!bypass) {
            return;
        }
        Signature fake = fakeSignature();
        if (fake == null) {
            return;
        }
        boolean applied = false;
        try {
            info.signatures = new Signature[]{fake};
            applied = info.signatures != null && info.signatures.length > 0;
        } catch (Throwable error) {
            Evidence.error("tamper.PackageInfo.signatures", error);
        }
        clearSigningInfo(info);
        if (applied) {
            Evidence.emit("neutralize", "tamper",
                    "tamper-applied:" + api, info.packageName);
        }
    }

    private static void handlePackageInfo(PackageInfo info, String api,
                                          boolean bypass, String target) {
        if (info == null || !isTarget(info.packageName, target)) {
            return;
        }
        applySignatureRead(info, api, bypass);
    }

    private static void handleResult(XC_MethodHook.MethodHookParam param,
                                     String api, boolean bypass, String target,
                                     boolean signatureFlags) {
        Object result = param.getResult();
        if (result instanceof PackageInfo) {
            PackageInfo info = (PackageInfo) result;
            // Sem flags de assinatura, a chamada generica so e tratada se
            // o PackageInfo ja veio com assinaturas carregadas.
            if (signatureFlags || hasSignatures(info)) {
                handlePackageInfo(info, api, bypass, target);
            }
            return;
        }
        if (!(result instanceof List)) {
            return;
        }
        for (Object item : (List<?>) result) {
            String pkg = packageNameOf(item);
            if (!isTarget(pkg, target)) {
                continue;
            }
            if (item instanceof PackageInfo) {
                if (signatureFlags || hasSignatures((PackageInfo) item)) {
                    handlePackageInfo((PackageInfo) item, api, bypass, target);
                }
            } else if (item instanceof ApplicationInfo && signatureFlags) {
                // ApplicationInfo nao carrega assinaturas: nada e alterado
                // e a chamada nao conta como sonda exercitada.
            }
        }
    }

    private static List<Method> candidateMethods(Class<?> clazz,
                                                 String[] names) {
        Set<String> wanted = new HashSet<>();
        for (String name : names) {
            wanted.add(name);
        }
        Set<String> seen = new HashSet<>();
        List<Method> methods = new ArrayList<>();
        for (Class<?> current = clazz; current != null
                && current != Object.class; current = current.getSuperclass()) {
            for (Method method : current.getDeclaredMethods()) {
                if (!wanted.contains(method.getName())) {
                    continue;
                }
                StringBuilder key = new StringBuilder(method.getName());
                for (Class<?> type : method.getParameterTypes()) {
                    key.append('|').append(type.getName());
                }
                if (seen.add(key.toString())) {
                    methods.add(method);
                }
            }
        }
        return methods;
    }

    private static Class<?> packageManagerClass() {
        try {
            return Class.forName("android.app.ApplicationPackageManager");
        } catch (Throwable ignored) {
            return PackageManager.class;
        }
    }

    private static int hookPackageInfo(final boolean bypass,
                                       final String target) {
        Class<?> clazz = packageManagerClass();
        int hooked = 0;
        for (final Method method : candidateMethods(clazz, SIGNATURE_METHODS)) {
            try {
                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            handleResult(param, method.getName(), bypass,
                                    target, requestsSignatures(param.args));
                        } catch (Throwable error) {
                            Evidence.error("tamper." + method.getName(), error);
                        }
                    }
                });
                hooked++;
            } catch (Throwable error) {
                Evidence.error("tamper." + method.getName(), error);
            }
        }
        return hooked;
    }

    private static int hookCheckSignatures(final boolean bypass,
                                           final String target) {
        Class<?> clazz = packageManagerClass();
        int hooked = 0;
        for (Method method : candidateMethods(
                clazz, new String[]{"checkSignatures"})) {
            try {
                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            String pkg1 = stringArg(param.args, 0);
                            String pkg2 = stringArg(param.args, 1);
                            if (!isTarget(pkg1, target)
                                    && !isTarget(pkg2, target)) {
                                return;
                            }
                            Evidence.emit(bypass ? "neutralize" : "observe",
                                    "tamper",
                                    "signature-read:checkSignatures",
                                    pkg1 + " / " + pkg2);
                            if (bypass) {
                                param.setResult(SIGNATURE_MISMATCH);
                                Evidence.emit("neutralize", "tamper",
                                        "tamper-applied:checkSignatures",
                                        pkg1 + " / " + pkg2);
                            }
                        } catch (Throwable error) {
                            Evidence.error("tamper.checkSignatures", error);
                        }
                    }
                });
                hooked++;
            } catch (Throwable error) {
                Evidence.error("tamper.checkSignatures", error);
            }
        }
        return hooked;
    }
}
