package burp.engine;

import burp.authz.AccessOracle;
import burp.scan.MethodPolicy;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The tool-layer check on every request the AI agent wants to send.
 *
 * <p>The model proposes; this decides. It looks at the bytes that are ABOUT TO BE SENT — not at the request
 * the user captured — because the model controls what changed in between: a path segment, a header, a raw
 * request. Checking only the captured request (what the engine used to do) let three things through:
 * <ul>
 *   <li>a write disguised as a read: {@code GET} with {@code X-HTTP-Method-Override: DELETE}, or a
 *       {@code _method=PUT} parameter, is executed as a write by many frameworks;</li>
 *   <li>a different virtual host: a changed {@code Host} header (or an absolute request target) reaches
 *       another application on the same address, outside what the user put in scope;</li>
 *   <li>a path the user's scope does not cover — the caller must check Burp's scope against
 *       {@link Decision#target}, the target actually requested.</li>
 * </ul>
 *
 * <p>Deny by default: a request that cannot be parsed is not sent. Which methods are allowed is not decided
 * here but by {@link MethodPolicy}, the one rule every engine follows.
 *
 * Pure and static — unit-tested without Burp.
 *
 * @author Zahid Eroglu
 */
public final class AgentRequestGuard {

    private AgentRequestGuard() {}

    /** Which agent tool is sending: decides which {@link MethodPolicy} rule applies. */
    public enum Tool {
        /** The agent changed something in the request (an id, a parameter, a header). */
        SEND_REQUEST,
        /** The captured request is replayed unchanged under another saved identity. */
        REPLAY_AS_SESSION
    }

    /** The verdict. When {@link #allowed} is false, {@link #reason} says why (shown to the model and logged). */
    public static final class Decision {
        public final boolean allowed;
        public final String reason;
        /** Method on the request line ("" when the request could not be parsed). */
        public final String method;
        /** Request target as it will be sent: origin-form path and query ("" when not parsed). */
        public final String target;
        /**
         * True when every method the server could act on (the request line and any override header or
         * {@code _method} field) is a read: GET, HEAD or OPTIONS. Always false on a refusal.
         */
        public final boolean readOnly;

        private Decision(boolean allowed, String reason, String method, String target, boolean readOnly) {
            this.allowed = allowed;
            this.reason = reason;
            this.method = method;
            this.target = target;
            this.readOnly = readOnly;
        }

        static Decision allow(String method, String target, boolean readOnly) {
            return new Decision(true, "", method, target, readOnly);
        }
        static Decision deny(String reason, String method, String target) {
            return new Decision(false, reason, method, target, false);
        }
    }

    /** Headers some frameworks and proxies honour as "treat this request as that method". */
    private static final String[] OVERRIDE_HEADERS = {
            "x-http-method-override", "x-http-method", "x-method-override" };

    /** Headers some front ends (IIS, Nginx rewrites, Symfony) honour as "route this request to that path". */
    private static final String[] REWRITE_HEADERS = { "x-original-url", "x-rewrite-url" };

    private static final Pattern METHOD_TOKEN = Pattern.compile("[A-Za-z]{1,16}");
    private static final Pattern FORM_METHOD_PARAM = Pattern.compile("(?:^|[&?;])_method=([^&;#\\s]*)");
    private static final Pattern JSON_METHOD_FIELD = Pattern.compile("\"_method\"\\s*:\\s*\"([^\"]*)\"");
    /** How much of a body is searched for a method-override field. */
    private static final int BODY_SCAN_LIMIT = 64 * 1024;

    /**
     * @param request        the exact bytes that would be sent
     * @param baseRequest    the request the user captured (defines the allowed {@code Host})
     * @param tool           which agent tool is sending
     * @param testEnvConsent true only when the user affirmed a test environment for this run
     */
    public static Decision check(byte[] request, byte[] baseRequest, Tool tool, boolean testEnvConsent) {
        Parsed req = parse(request);
        if (req == null) return Decision.deny("istek çözümlenemedi (istek satırı geçersiz)", "", "");
        Parsed base = parse(baseRequest);
        if (base == null) return Decision.deny("temel istek çözümlenemedi", req.method, "");
        if (tool == null) return Decision.deny("araç belirtilmedi", req.method, "");

        // 1) Where the request goes: same virtual host as the captured request, nothing else.
        if (req.hosts.size() > 1) {
            return Decision.deny("birden fazla Host başlığı", req.method, "");
        }
        String baseHost = base.hosts.isEmpty() ? null : base.hosts.get(0);
        String reqHost = req.hosts.isEmpty() ? null : req.hosts.get(0);
        if (baseHost == null ? reqHost != null : !baseHost.equalsIgnoreCase(reqHost)) {
            return Decision.deny("Host başlığı yakalanan istekten farklı — başka bir sanal host'a gönderim yok",
                    req.method, "");
        }

        String target = originForm(req.target, baseHost);
        if (target == null) {
            return Decision.deny("istek hedefi başka bir host'a işaret ediyor ya da geçersiz", req.method, "");
        }

        // A logout is a GET on many sites, so the method rules below would let it through as a "read".
        // Sending it with a live session ends that session for everything that runs afterwards.
        if (AccessOracle.endsSession(percentDecoded(pathOf(target)))) {
            return Decision.deny("oturumu sonlandıran uç (logout vb.) yeniden gönderilmez", req.method, target);
        }
        // A URL-rewrite header is where some servers really route the request: it must pass the same host
        // and session-ending checks as the request line, or it would walk around them.
        for (String rewrite : req.rewrites) {
            String rt = originForm(rewrite, baseHost);
            if (rt == null) {
                return Decision.deny("URL yeniden yazma başlığı başka bir host'a işaret ediyor ya da geçersiz",
                        req.method, target);
            }
            if (AccessOracle.endsSession(percentDecoded(pathOf(rt)))) {
                return Decision.deny("URL yeniden yazma başlığı oturumu sonlandıran bir uca (logout vb.) gidiyor",
                        req.method, target);
            }
        }

        // 2) What the request does: every method the server could act on must be allowed.
        Set<String> effective = new LinkedHashSet<>();
        effective.add(req.method);
        effective.addAll(req.overrides);
        for (String m : effective) {
            boolean ok = tool == Tool.REPLAY_AS_SESSION
                    ? MethodPolicy.crossOwnerReplayAllowed(m, testEnvConsent)
                    : MethodPolicy.idSwapAllowed(m, testEnvConsent);
            if (!ok) {
                boolean override = !m.equals(req.method);
                return Decision.deny((override ? "metot geçersiz kılma (override) '" : "metot '") + m + "' "
                        + (testEnvConsent ? "bu araçla hiçbir koşulda gönderilmez"
                                          : "salt-okunur modda gönderilmez"), req.method, target);
            }
        }
        boolean readOnly = true;
        for (String m : effective) {
            if (!(m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS"))) { readOnly = false; break; }
        }
        return Decision.allow(req.method, target, readOnly);
    }

    /**
     * The URL a guarded request resolves to, for the caller's scope check; null when it cannot be built
     * (the caller must then refuse to send).
     */
    public static URL urlOf(String protocol, String host, int port, String target) {
        try {
            if (protocol == null || host == null || target == null || !target.startsWith("/")) return null;
            return new URL(protocol, host, port, target);
        } catch (Exception e) {
            return null;
        }
    }

    // ------------------------------------------------------------------ parsing

    private static final class Parsed {
        String method;
        String target;
        final List<String> hosts = new ArrayList<>();
        /** Upper-cased methods named by an override header or a {@code _method} field. */
        final Set<String> overrides = new LinkedHashSet<>();
        /** Paths named by a URL-rewrite header: where some servers actually route the request. */
        final List<String> rewrites = new ArrayList<>();
    }

    private static Parsed parse(byte[] raw) {
        if (raw == null || raw.length == 0) return null;
        // Header bytes are ASCII; ISO-8859-1 keeps every byte as one char so offsets stay exact.
        String text = new String(raw, StandardCharsets.ISO_8859_1);
        int headEnd = text.indexOf("\r\n\r\n");
        int sepLen = 4;
        if (headEnd < 0) {
            headEnd = text.indexOf("\n\n");
            sepLen = 2;
        }
        String head = headEnd < 0 ? text : text.substring(0, headEnd);
        String body = headEnd < 0 ? "" : text.substring(headEnd + sepLen);

        String[] lines = head.split("\r?\n");
        if (lines.length == 0) return null;
        String[] parts = lines[0].trim().split(" +");
        if (parts.length != 3 || !parts[2].startsWith("HTTP/")) return null;
        if (!METHOD_TOKEN.matcher(parts[0]).matches()) return null;

        Parsed p = new Parsed();
        p.method = parts[0].toUpperCase(Locale.ROOT);
        p.target = parts[1];

        String contentType = "";
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            if (name.equals("host")) {
                p.hosts.add(value);
            } else if (name.equals("content-type")) {
                contentType = value.toLowerCase(Locale.ROOT);
            } else {
                for (String h : OVERRIDE_HEADERS) {
                    if (name.equals(h)) addOverride(p, value);
                }
                for (String h : REWRITE_HEADERS) {
                    if (name.equals(h)) p.rewrites.add(value);
                }
            }
        }

        int q = p.target.indexOf('?');
        if (q >= 0) collect(FORM_METHOD_PARAM, p.target.substring(q), p);

        if (!body.isEmpty()) {
            String scan = body.length() > BODY_SCAN_LIMIT ? body.substring(0, BODY_SCAN_LIMIT) : body;
            String trimmed = scan.trim();
            boolean json = contentType.contains("json") || trimmed.startsWith("{") || trimmed.startsWith("[");
            if (json) collect(JSON_METHOD_FIELD, scan, p);
            if (!json || contentType.contains("x-www-form-urlencoded")) collect(FORM_METHOD_PARAM, scan, p);
        }
        return p;
    }

    private static void collect(Pattern pattern, String text, Parsed into) {
        // Servers decode parameter names, so "%5Fmethod" is the same field as "_method".
        Matcher m = pattern.matcher(text.replace("%5f", "_").replace("%5F", "_"));
        while (m.find()) addOverride(into, m.group(1));
    }

    private static void addOverride(Parsed p, String value) {
        if (value == null) return;
        String v = value.trim().toUpperCase(Locale.ROOT);
        // An override that is not a plain method token is still an override attempt: keep it, so the method
        // policy rejects it instead of it slipping through as "nothing to check".
        if (!v.isEmpty()) p.overrides.add(v);
    }

    /**
     * The request target in origin-form ("/path?query"), or null when it is not acceptable. An absolute-form
     * target is accepted only when it names the same host as the captured request's Host header.
     */
    /** The path part of an origin-form target (no query, no fragment). */
    private static String pathOf(String target) {
        int end = target.length();
        int q = target.indexOf('?');
        int h = target.indexOf('#');
        if (q >= 0) end = Math.min(end, q);
        if (h >= 0) end = Math.min(end, h);
        return target.substring(0, end);
    }

    /** {@code s} with its %XX escapes decoded once, the way the server will read the path. */
    private static String percentDecoded(String s) {
        if (s.indexOf('%') < 0) return s;
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    sb.append((char) (hi * 16 + lo));
                    i += 2;
                    continue;
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static String originForm(String target, String baseHost) {
        if (target == null || target.isEmpty()) return null;
        if (target.startsWith("/")) {
            return target.startsWith("//") ? null : target; // "//host/x" is read as another authority by some stacks
        }
        String lower = target.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) return null; // "*", authority-form, junk
        if (baseHost == null) return null;
        int authStart = target.indexOf("://") + 3;
        int authEnd = authStart;
        while (authEnd < target.length()) {
            char c = target.charAt(authEnd);
            if (c == '/' || c == '?' || c == '#') break;
            authEnd++;
        }
        String authority = target.substring(authStart, authEnd);
        if (authority.contains("@")) return null; // userinfo: classic host-confusion vector
        if (!hostOnly(authority).equalsIgnoreCase(hostOnly(baseHost))) return null;
        String rest = target.substring(authEnd);
        if (rest.isEmpty()) return "/";
        return rest.startsWith("/") ? rest : "/" + rest;
    }

    private static String hostOnly(String hostPort) {
        String h = hostPort.trim();
        if (h.startsWith("[")) { // IPv6 literal
            int close = h.indexOf(']');
            return close > 0 ? h.substring(0, close + 1) : h;
        }
        int colon = h.lastIndexOf(':');
        return colon > 0 ? h.substring(0, colon) : h;
    }
}
