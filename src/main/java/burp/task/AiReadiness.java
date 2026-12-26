package burp.task;

import burp.AiApiClient;
import burp.ScanLogger;
import burp.Settings;
import burp.i18n.I18n;
import burp.llm.ProviderPreset;

import java.awt.EventQueue;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Is the AI model the task would talk to actually usable?
 *
 * <p>Two separate questions. {@link #assess} answers "is the minimum needed for a call present" from the
 * settings alone — URL, model and, where the provider needs one, a key (its presence only; the value is never
 * read into anything shown or logged). {@link #check} answers "does it answer" with ONE call to the existing
 * single-model connection test, and keeps the result for a short while so a start right after a manual test
 * does not probe again. The cached result belongs to one settings fingerprint: any change of provider, URL,
 * model or credentials makes it stale.
 *
 * <p>What the user sees is only a generic {@link Category}; the raw reply or exception text goes to the scan
 * log as one line with credentials, Authorization values and URL userinfo removed.
 *
 * @author Zahid Eroglu
 */
public final class AiReadiness {

    /** How long a probe result counts as fresh. */
    public static final long DEFAULT_TTL_MS = 2 * 60 * 1000L;
    /** Upper bound for the probe's timeouts (the configured scan timeout is often minutes). */
    public static final int PROBE_TIMEOUT_S = 15;
    private static final int LOG_MAX = 400;

    /** A piece a call cannot do without. */
    public enum Piece {
        KEY, MODEL, URL;

        public String i18nKey() { return "task.ui.ai.piece." + name().toLowerCase(Locale.ROOT); }
    }

    /** What a connection check came to — the only thing about it the screen shows. */
    public enum Category {
        REACHABLE, NO_CONNECTION, UNAUTHORIZED, MODEL_NOT_FOUND, TIMEOUT, RATE_LIMITED, OTHER;

        public String i18nKey() { return "task.ui.ai.cat." + name().toLowerCase(Locale.ROOT); }
    }

    /** Whether the settings hold the minimum for a call, and if not, which pieces are missing. */
    public static final class Config {
        public final String provider;
        public final Set<Piece> missing;

        Config(String provider, Set<Piece> missing) {
            this.provider = provider;
            this.missing = Collections.unmodifiableSet(missing.isEmpty() ? EnumSet.noneOf(Piece.class) : EnumSet.copyOf(missing));
        }

        public boolean configured() { return missing.isEmpty(); }
    }

    /** The outcome of one probe. */
    public static final class Probe {
        public final Category category;
        public final long latencyMs;
        final long at;
        final String fingerprint;

        Probe(Category category, long latencyMs, long at, String fingerprint) {
            this.category = category;
            this.latencyMs = latencyMs;
            this.at = at;
            this.fingerprint = fingerprint;
        }

        public boolean reachable() { return category == Category.REACHABLE; }

        /** A result for tests and callers that have no settings to fingerprint. */
        public static Probe of(Category category, long latencyMs) {
            return new Probe(category, latencyMs, 0L, "");
        }
    }

    /** What the connection test reported, before it is reduced to a category. */
    public static final class Raw {
        public final boolean success;
        public final int responseCode;
        public final String message;
        public final String details;
        public final long latencyMs;

        public Raw(boolean success, int responseCode, String message, String details, long latencyMs) {
            this.success = success;
            this.responseCode = responseCode;
            this.message = message == null ? "" : message;
            this.details = details == null ? "" : details;
            this.latencyMs = latencyMs;
        }

        public static Raw of(AiApiClient.ConnectionTestResult r) {
            if (r == null) return new Raw(false, 0, "no result", "", 0L);
            return new Raw(r.success, r.responseCode, r.message, r.errorDetails, r.responseTime);
        }
    }

    /** Runs the connection test. Blocking. */
    public interface Prober {
        Raw probe() throws Exception;
    }

    private final Prober prober;
    private final Supplier<? extends Collection<String>> secrets;
    private final Consumer<String> log;
    private final LongSupplier clock;
    private final long ttlMs;
    private final Object probeLock = new Object();
    private Probe last;   // guarded by this

    /** Production: the scan log, the wall clock, a two-minute cache. */
    public AiReadiness(Prober prober, Supplier<? extends Collection<String>> secrets) {
        this(prober, secrets, line -> ScanLogger.get().log("ai", line), System::currentTimeMillis, DEFAULT_TTL_MS);
    }

    public AiReadiness(Prober prober, Supplier<? extends Collection<String>> secrets, Consumer<String> log,
                       LongSupplier clock, long ttlMs) {
        if (prober == null) throw new IllegalArgumentException("prober is required");
        this.prober = prober;
        this.secrets = secrets;
        this.log = log;
        this.clock = clock == null ? System::currentTimeMillis : clock;
        this.ttlMs = ttlMs;
    }

    // ================================================================== cache

    /** The last probe for these settings while it is fresh, else null. Never probes. */
    public synchronized Probe fresh(String fingerprint) {
        Probe p = last;
        if (p == null || fingerprint == null || !fingerprint.equals(p.fingerprint)) return null;
        long age = clock.getAsLong() - p.at;
        return age >= 0 && age < ttlMs ? p : null;
    }

    /** Forget the last result. */
    public synchronized void invalidate() {
        last = null;
    }

    // ================================================================== probing

    /**
     * Probe once and remember the result. With {@code force} false a fresh result for the same settings is
     * returned instead. Blocking — and refused on the event dispatch thread, where it would freeze Burp.
     */
    public Probe check(String fingerprint, boolean force) {
        if (EventQueue.isDispatchThread()) {
            throw new IllegalStateException("the AI connection check must not run on the event dispatch thread");
        }
        synchronized (probeLock) {   // one probe at a time; a caller that waited gets the result it waited for
            if (!force) {
                Probe cached = fresh(fingerprint);
                if (cached != null) return cached;
            }
            Raw raw;
            Exception failure = null;
            long started = clock.getAsLong();
            try {
                raw = prober.probe();
            } catch (Exception e) {
                failure = e;
                raw = new Raw(false, 0, e.getClass().getSimpleName(), e.getMessage(), clock.getAsLong() - started);
            }
            if (raw == null) raw = new Raw(false, 0, "no result", "", 0L);
            Category category = failure == null ? categorize(raw) : categorize(failure, raw);
            Probe p = new Probe(category, Math.max(0L, raw.latencyMs), clock.getAsLong(), fingerprint == null ? "" : fingerprint);
            synchronized (this) {
                last = p;
            }
            writeLog(category, raw);
            return p;
        }
    }

    private void writeLog(Category category, Raw raw) {
        if (log == null) return;
        StringBuilder sb = new StringBuilder("AI connection check: ").append(category)
                .append(" (").append(raw.latencyMs).append(" ms");
        if (raw.responseCode > 0) sb.append(", HTTP ").append(raw.responseCode);
        sb.append(')');
        if (category != Category.REACHABLE) {
            sb.append(" — ").append(raw.message);
            if (!raw.details.isEmpty()) sb.append(" | ").append(raw.details);
        }
        Collection<String> known;
        try {
            known = secrets == null ? null : secrets.get();
        } catch (RuntimeException e) {
            known = null;
        }
        try {
            log.accept(sanitize(sb.toString(), known));
        } catch (RuntimeException ignore) {
            // logging never breaks the check
        }
    }

    /** The category of a connection-test report. */
    public static Category categorize(Raw r) {
        if (r == null) return Category.OTHER;
        if (r.success) return Category.REACHABLE;
        int code = r.responseCode;
        if (code == 401 || code == 403) return Category.UNAUTHORIZED;
        if (code == 404) return Category.MODEL_NOT_FOUND;
        if (code == 429) return Category.RATE_LIMITED;
        String text = (r.message + " " + r.details).toLowerCase(Locale.ROOT);
        if (text.contains("timeout") || text.contains("timed out")) return Category.TIMEOUT;
        if (text.contains("ratelimit") || text.contains("rate limit") || text.contains("rate-limit")
                || text.contains(" 429")) return Category.RATE_LIMITED;
        if (text.contains("connection refused") || text.contains("connectexception")
                || text.contains("unknown host") || text.contains("unknownhost")
                || text.contains("noroutetohost") || text.contains("no route to host")
                || text.contains("ssl") || text.contains("invalid url")
                || text.contains("url is not set") || text.contains("malformedurl")) return Category.NO_CONNECTION;
        if (text.contains("failed: 401") || text.contains("failed: 403") || text.contains("unauthorized")
                || text.contains("invalid_client") || text.contains("invalid_grant")) return Category.UNAUTHORIZED;
        if (text.contains("model_not_found") || text.contains("model not found")) return Category.MODEL_NOT_FOUND;
        return Category.OTHER;
    }

    private static Category categorize(Exception e, Raw raw) {
        if (e instanceof java.net.SocketTimeoutException) return Category.TIMEOUT;
        if (e instanceof java.net.ConnectException || e instanceof java.net.UnknownHostException
                || e instanceof java.net.MalformedURLException) return Category.NO_CONNECTION;
        return categorize(raw);
    }

    // ================================================================== log hygiene

    private static final Pattern AUTH_HEADER = Pattern.compile(
            "(?i)(authorization|x-api-key|api-key|proxy-authorization)(\\s*[:=]\\s*)(?:(?:bearer|basic|token)\\s+)?[^\\s,;\"'}]+");
    private static final Pattern BEARER = Pattern.compile("(?i)\\b(bearer|basic)\\s+[A-Za-z0-9._~+/=-]{4,}");
    private static final Pattern NAMED_SECRET = Pattern.compile(
            "(?i)\\b(api[_-]?key|apikey|access_token|refresh_token|client_secret|password|secret|token)(\"?\\s*[:=]\\s*\"?)[^\\s,;&\"'}]+");
    private static final Pattern USERINFO = Pattern.compile("(?i)\\b([a-z][a-z0-9+.-]*://)[^/@\\s]+@");
    private static final Pattern KEY_LIKE = Pattern.compile("\\b(sk|rk|pk)-[A-Za-z0-9_-]{8,}");

    /**
     * One log line from untrusted text: no line breaks, no known secret values, no Authorization or key-like
     * values, no user:password in URLs, bounded length.
     */
    public static String sanitize(String text, Collection<String> knownSecrets) {
        if (text == null) return "";
        String s = text;
        if (knownSecrets != null) {
            List<String> sorted = new ArrayList<>();
            for (String k : knownSecrets) if (k != null && k.trim().length() >= 4) sorted.add(k.trim());
            // longest first, so a secret that contains another is removed whole
            Collections.sort(sorted, (a, b) -> b.length() - a.length());
            for (String k : sorted) s = s.replace(k, "[redacted]");
        }
        s = s.replaceAll("[\\r\\n\\t\\u2028\\u2029\\u0085]+", " ");
        s = USERINFO.matcher(s).replaceAll("$1");
        s = AUTH_HEADER.matcher(s).replaceAll("$1$2[redacted]");
        s = BEARER.matcher(s).replaceAll("$1 [redacted]");
        s = NAMED_SECRET.matcher(s).replaceAll("$1$2[redacted]");
        s = KEY_LIKE.matcher(s).replaceAll("[redacted]");
        s = s.replaceAll(" {2,}", " ").trim();
        if (s.length() > LOG_MAX) s = s.substring(0, LOG_MAX) + "…";
        return s;
    }

    // ================================================================== settings

    /** Which pieces a call with these settings would be missing. Reads the key's presence only. */
    public static Config assess(Settings s) {
        EnumSet<Piece> missing = EnumSet.noneOf(Piece.class);
        if (s == null) {
            missing.add(Piece.URL);
            missing.add(Piece.MODEL);
            missing.add(Piece.KEY);
            return new Config("", missing);
        }
        String provider = providerOf(s);
        if ("local".equals(provider)) {
            if (!usableUrl(s.getLocalApiUrl())) missing.add(Piece.URL);
            if (blank(s.getLocalModel())) missing.add(Piece.MODEL);
            // a key is optional for local servers
        } else if ("gateway".equals(provider)) {
            if (!usableUrl(s.getGatewayApiUrl()) || !usableUrl(s.getGatewayTokenUrl())) missing.add(Piece.URL);
            // The token exchange cannot be attempted without these; together they are the gateway's "key".
            // The client secret is NOT required here: the client sends an empty one for a public client, and
            // calling a working setup "not configured" would switch every AI feature off. A secret that is
            // missing but needed shows up as "unauthorized" in the connection check instead.
            if (blank(s.getGatewayUsername()) || blank(s.getGatewayPassword())
                    || blank(s.getGatewayClientId())) missing.add(Piece.KEY);
            // The model id is optional for a gateway: the client leaves it out and the gateway picks one.
        } else {
            if (!usableUrl(s.getApiUrl())) missing.add(Piece.URL);
            if (blank(s.getModel())) missing.add(Piece.MODEL);
            ProviderPreset preset = ProviderPreset.hosted(s.getHostedVendor());
            if (preset != null && preset.keyRequired && blank(s.getApiKey())) missing.add(Piece.KEY);
        }
        return new Config(provider, missing);
    }

    /** "hosted", "local" or "gateway" — the same reading {@link AiApiClient#createClient} makes. */
    static String providerOf(Settings s) {
        String p = s.getApiProvider();
        if ("local".equals(p) || "gateway".equals(p)) return p;
        return "hosted";
    }

    /** "local · model", "gateway · model" or "vendor · model" — which model a task would talk to. */
    public static String label(Settings s) {
        String provider = s.getApiProvider() == null ? "" : s.getApiProvider();
        String who, model;
        if ("local".equals(provider)) {
            who = I18n.t("task.ui.ai.local");
            model = s.getLocalModel();
        } else if ("gateway".equals(provider)) {
            who = "gateway";
            model = s.getGatewayModel();
        } else {
            who = s.getHostedVendor() == null || s.getHostedVendor().trim().isEmpty() ? provider : s.getHostedVendor();
            model = s.getModel();
        }
        return (model == null || model.trim().isEmpty()) ? who : who + " · " + model.trim();
    }

    /**
     * A digest of everything that decides where a probe goes and how it authenticates. Only compared, never
     * shown or logged.
     */
    public static String fingerprint(Settings s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (Object v : new Object[]{providerOf(s), s.getHostedVendor(), s.getApiUrl(), s.getModel(), s.getApiKey(),
                s.getLocalApiUrl(), s.getLocalModel(), s.getLocalApiKey(), s.isLocalThinkingEnabled(),
                s.getGatewayApiUrl(), s.getGatewayTokenUrl(), s.getGatewayUsername(), s.getGatewayPassword(),
                s.getGatewayClientId(), s.getGatewayClientSecret(), s.getGatewayRequestedSubject(),
                s.isAllowInsecureSsl()}) {
            sb.append(v == null ? "" : String.valueOf(v)).append('\u0000');
        }
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(sb.toString().getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : d) hex.append(String.format(Locale.ROOT, "%02x", b));
            return hex.toString();
        } catch (Exception e) {
            return Integer.toHexString(sb.toString().hashCode());
        }
    }

    /** The credential values a log line must never carry. */
    public static List<String> secretsOf(Settings s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        for (String v : new String[]{s.getApiKey(), s.getLocalApiKey(), s.getGatewayPassword(),
                s.getGatewayClientSecret(), s.getGatewayUsername()}) {
            if (!blank(v)) out.add(v.trim());
        }
        return out;
    }

    /**
     * The existing single-model connection test against a copy of {@code live}, with its timeouts capped so a
     * dead endpoint answers in seconds rather than minutes.
     */
    public static Raw probeSettings(Settings live, int maxTimeoutS) {
        Settings copy = new Settings();
        copy.copyFrom(live);
        int t = live.getTimeout() <= 0 ? maxTimeoutS : Math.min(live.getTimeout(), maxTimeoutS);
        copy.setTimeout(Math.max(1, t));
        return Raw.of(AiApiClient.createClient(copy).testConnectionDetailed());
    }

    // ================================================================== helpers

    private static boolean blank(String v) {
        return v == null || v.trim().isEmpty();
    }

    /** An http(s) URL with a host, and not one of the shipped placeholders. */
    static boolean usableUrl(String v) {
        if (blank(v)) return false;
        String u = v.trim();
        String lower = u.toLowerCase(Locale.ROOT);
        if (lower.contains("your-llm-gateway.example.com") || lower.contains("your-resource.")) return false;
        try {
            java.net.URL url = new java.net.URL(u);
            String proto = url.getProtocol() == null ? "" : url.getProtocol().toLowerCase(Locale.ROOT);
            return ("http".equals(proto) || "https".equals(proto)) && url.getHost() != null && !url.getHost().isEmpty();
        } catch (Exception e) {
            return false;
        }
    }
}
