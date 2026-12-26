package burp.recon;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads client-side JavaScript (bundles, inline scripts, source-map sources) and pulls out what the server
 * never lists: API endpoints and their methods, GraphQL operations, WebSocket URLs, request field names,
 * hard-coded secrets, internal or non-production hosts, and source-map references.
 *
 * <p>Pure and stateless apart from the {@link Inventory} it fills — no Burp types, no network — so every
 * rule is unit-tested. Regex-based on purpose: a JS parser would choke on minified bundles and add a
 * dependency, and every result here is a lead that a later step verifies or a human reads.
 *
 * @author Zahid Eroglu
 */
public final class JsAnalyzer {

    private JsAnalyzer() {}

    /** At most this much of one script is read (minified bundles can be many MB). */
    public static final int MAX_SCRIPT_CHARS = 3_000_000;
    /** Caps so a huge app cannot make the inventory itself a problem. */
    public static final int MAX_ENDPOINTS = 2000;
    public static final int MAX_PARAMS = 400;

    // ------------------------------------------------------------------ results

    /** One endpoint referenced from JS. */
    public static final class Endpoint {
        /** Upper-case method when the code shows it ("GET", "POST" …), else "". */
        public final String method;
        /** Absolute URL host, or "" for a path relative to the page's own host. */
        public final String host;
        /** Path (and query, if any) with template parts written as {name}. Starts with "/". */
        public final String path;
        /** Where it was seen (script URL). */
        public final String source;
        /** Looks like an API call rather than a page route: /api/, /rest/, /vN/, graphql, or a known method. */
        public final boolean apiLike;

        Endpoint(String method, String host, String path, String source, boolean apiLike) {
            this.method = method;
            this.host = host;
            this.path = path;
            this.source = source;
            this.apiLike = apiLike;
        }

        /** True when the path still has an unresolved {placeholder}. */
        public boolean templated() { return path.indexOf('{') >= 0; }

        String key() { return method + " " + host + path; }

        @Override public String toString() {
            return (method.isEmpty() ? "?" : method) + " " + (host.isEmpty() ? "" : "//" + host) + path;
        }
    }

    /** A hard-coded secret. The raw value never leaves this class: only {@link #masked}. */
    public static final class Secret {
        /** Kind, e.g. "AWS access key", "Private key", "Generic secret". */
        public final String kind;
        public final String masked;
        /** "High" | "Medium" | "Low". */
        public final String severity;
        public final String source;
        /** The variable/key name it was assigned to, when the pattern shows one. */
        public final String name;

        Secret(String kind, String masked, String severity, String source, String name) {
            this.kind = kind;
            this.masked = masked;
            this.severity = severity;
            this.source = source;
            this.name = name == null ? "" : name;
        }
    }

    /** GraphQL operation embedded in the client. */
    public static final class GraphqlOp {
        public final String type; // query | mutation | subscription
        public final String name;
        public final String source;

        GraphqlOp(String type, String name, String source) {
            this.type = type;
            this.name = name;
            this.source = source;
        }
    }

    /** Everything found across all scripts of one target. Not thread-safe. */
    public static final class Inventory {
        private final Map<String, Endpoint> endpoints = new LinkedHashMap<>();
        private final Map<String, Secret> secrets = new LinkedHashMap<>();
        private final Map<String, GraphqlOp> graphql = new LinkedHashMap<>();
        public final Set<String> webSockets = new LinkedHashSet<>();
        public final Set<String> params = new LinkedHashSet<>();
        /** Internal / non-production hosts referenced from the client. */
        public final Set<String> internalHosts = new LinkedHashSet<>();
        /** Every other host the client talks to (API gateways, CDNs, third parties). */
        public final Set<String> otherHosts = new LinkedHashSet<>();
        /** sourceMappingURL values, keyed by the script that declared them. */
        public final Map<String, String> sourceMapRefs = new LinkedHashMap<>();
        /** Scripts that carried their whole source map inline (data: URI). */
        public final Set<String> inlineSourceMaps = new LinkedHashSet<>();
        public int scripts;

        public List<Endpoint> endpoints() { return new ArrayList<>(endpoints.values()); }
        public List<Secret> secrets() { return new ArrayList<>(secrets.values()); }
        public List<GraphqlOp> graphqlOps() { return new ArrayList<>(graphql.values()); }

        void addEndpoint(Endpoint e) {
            if (endpoints.size() >= MAX_ENDPOINTS) return;
            Endpoint old = endpoints.get(e.key());
            // Keep the first sighting, but upgrade a method-less entry when a later one shows the method.
            if (old == null) {
                String unknownKey = " " + e.host + e.path;
                if (!e.method.isEmpty() && endpoints.containsKey(unknownKey)) endpoints.remove(unknownKey);
                else if (e.method.isEmpty() && hasKnownMethod(e.host, e.path)) return;
                endpoints.put(e.key(), e);
            }
        }

        private boolean hasKnownMethod(String host, String path) {
            for (Endpoint x : endpoints.values()) {
                if (!x.method.isEmpty() && x.host.equals(host) && x.path.equals(path)) return true;
            }
            return false;
        }
    }

    // ------------------------------------------------------------------ patterns

    /** String literals: "…", '…', `…` (no newlines; escapes skipped). */
    private static final Pattern STRING_LIT = Pattern.compile(
            "\"((?:[^\"\\\\\\r\\n]|\\\\.){1,300})\"|'((?:[^'\\\\\\r\\n]|\\\\.){1,300})'|`((?:[^`\\\\]|\\\\.){1,300})`");
    private static final Pattern TEMPLATE_EXPR = Pattern.compile("\\$\\{[^}]{0,80}}");
    private static final Pattern COLON_PARAM = Pattern.compile("/:([A-Za-z_][A-Za-z0-9_]*)");
    private static final Pattern PATH_CHARS = Pattern.compile("/[A-Za-z0-9_\\-./{}~%@=?&,:+]*");
    private static final Pattern ABS_URL = Pattern.compile("^(?:https?:)?//([A-Za-z0-9.-]+(?::\\d{1,5})?)(/[^\\s]*)?$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern RELATIVE_API = Pattern.compile("^(?:api|rest|graphql|v\\d{1,2})/[A-Za-z0-9_\\-./{}]*$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern STATIC_EXT = Pattern.compile(
            "\\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|txt"
                    + "|html?|xml|zip|gz|md|scss|less|ts|tsx|jsx|vue)(?:\\?.*)?$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern API_HINT = Pattern.compile("(^|/)(api|rest|graphql|gql|v\\d{1,2}|services?|rpc)(/|$)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern METHOD_CALL_BEFORE = Pattern.compile(
            "\\.(get|post|put|patch|delete|head)\\s*\\(\\s*(?:[A-Za-z_$][\\w$.]*\\s*\\+\\s*)?$", Pattern.CASE_INSENSITIVE);
    private static final Pattern METHOD_PROP_NEAR = Pattern.compile(
            "method\\s*:\\s*[\"'`](GET|POST|PUT|PATCH|DELETE|HEAD)[\"'`]", Pattern.CASE_INSENSITIVE);
    private static final Pattern GRAPHQL_OP = Pattern.compile(
            "\\b(query|mutation|subscription)\\s+([A-Za-z_][A-Za-z0-9_]{1,80})\\s*[({]");
    private static final Pattern WS_URL = Pattern.compile("wss?://[A-Za-z0-9.\\-:]+(?:/[^\\s\"'`)]*)?");
    private static final Pattern APPEND_PARAM = Pattern.compile(
            "\\.(?:append|set)\\(\\s*[\"']([A-Za-z_][A-Za-z0-9_\\-.\\[\\]]{0,40})[\"']\\s*,");
    private static final Pattern PARAMS_OBJECT = Pattern.compile(
            "\\b(?:params|data|body|variables)\\s*:\\s*\\{([^{}]{1,400})}");
    private static final Pattern OBJECT_KEY = Pattern.compile("(?:^|[,{\\s])[\"']?([A-Za-z_][A-Za-z0-9_]{0,40})[\"']?\\s*:");
    private static final Pattern QUERY_PARAM = Pattern.compile("[?&]([A-Za-z_][A-Za-z0-9_\\-.\\[\\]]{0,40})=");
    private static final Pattern SOURCE_MAP = Pattern.compile("//[#@]\\s*sourceMappingURL\\s*=\\s*(\\S+)");
    private static final Pattern INLINE_SCRIPT = Pattern.compile(
            "<script\\b(?![^>]*\\bsrc\\s*=)[^>]*>(.*?)</script>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern SCRIPT_TYPE = Pattern.compile("\\btype\\s*=\\s*[\"']?([^\"'\\s>]+)", Pattern.CASE_INSENSITIVE);

    /** Paths that are almost never endpoints even though they start with "/". */
    private static final Pattern NOT_A_PATH = Pattern.compile(
            "^/(?:[A-Za-z]{1,3}|\\d+|[*/.]+)?$|[\\s*\\\\<>|^\"'`()\\[\\]]|^/(?:MM|DD|YYYY|YY|dd|mm|yyyy|HH)/|^//");

    // ------------------------------------------------------------------ secrets

    private static final class SecretRule {
        final String kind; final Pattern pattern; final String severity; final int group;
        SecretRule(String kind, String regex, String severity, int group) {
            this.kind = kind; this.pattern = Pattern.compile(regex); this.severity = severity; this.group = group;
        }
    }

    private static final List<SecretRule> SECRET_RULES = Arrays.asList(
            new SecretRule("AWS access key", "\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b", "High", 1),
            new SecretRule("GitHub token", "\\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\\b", "High", 1),
            new SecretRule("Slack token", "\\b(xox[abprs]-[A-Za-z0-9-]{10,})\\b", "High", 1),
            new SecretRule("Stripe secret key", "\\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\\b", "High", 1),
            new SecretRule("SendGrid API key", "\\b(SG\\.[0-9A-Za-z_-]{22}\\.[0-9A-Za-z_-]{43})\\b", "High", 1),
            new SecretRule("Private key", "(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)", "High", 1),
            new SecretRule("Credentials in URL", "\\bhttps?://([A-Za-z0-9._%-]{1,64}:[^@\\s/\"'`]{3,64})@[A-Za-z0-9.-]+",
                    "High", 1),
            // Browser keys for Google APIs are often public by design; the issue is a missing restriction.
            new SecretRule("Google API key", "\\b(AIza[0-9A-Za-z_-]{35})\\b", "Low", 1),
            new SecretRule("JSON Web Token", "\\b(eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})\\b",
                    "Medium", 1));

    /** {@code apiKey: "…"}, {@code client_secret = '…'} — a named assignment of a long literal. */
    private static final Pattern GENERIC_SECRET = Pattern.compile(
            "[\"']?([A-Za-z_]*(?:api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|access[_-]?token"
                    + "|auth[_-]?token|private[_-]?key|password|passwd)[A-Za-z_]*)[\"']?\\s*[:=]\\s*[\"']([^\"'\\s]{8,200})[\"']",
            Pattern.CASE_INSENSITIVE);

    /** Names that hold settings ABOUT a secret (labels, rules, header names), not the secret itself. */
    private static final Set<String> NOT_SECRET_WORDS = new HashSet<>(Arrays.asList(
            "label", "placeholder", "hint", "field", "input", "pattern", "regex", "policy", "error", "message",
            "length", "min", "max", "header", "param", "name", "type", "storage", "cookie", "url", "path", "route",
            "title", "text", "confirm", "strength", "rule"));

    /** True when a word of the name (camelCase / snake_case split) marks it as a setting, not a secret. */
    static boolean notSecretName(String name) {
        for (String w : name.replaceAll("([a-z0-9])([A-Z])", "$1_$2").toLowerCase(Locale.ROOT).split("[_\\-]+")) {
            if (NOT_SECRET_WORDS.contains(w)) return true;
        }
        return false;
    }

    private static final List<String> PLACEHOLDER_HINTS = Arrays.asList(
            "xxx", "your", "example", "sample", "changeme", "change_me", "placeholder", "dummy", "test", "todo",
            "redacted", "<", "${", "{{", "process.env", "undefined", "null", "password", "secret", "****", "....");

    // ------------------------------------------------------------------ public API

    /** Analyse one script and add what it holds to {@code into}. {@code sourceUrl} is only a label. */
    public static void analyzeScript(String js, String sourceUrl, Inventory into) {
        if (js == null || js.isEmpty() || into == null) return;
        String src = sourceUrl == null ? "" : sourceUrl;
        String text = js.length() > MAX_SCRIPT_CHARS ? js.substring(0, MAX_SCRIPT_CHARS) : js;
        into.scripts++;

        Matcher sm = SOURCE_MAP.matcher(text);
        String mapRef = null;
        while (sm.find()) mapRef = sm.group(1); // the last one is authoritative
        if (mapRef != null) {
            if (mapRef.regionMatches(true, 0, "data:", 0, 5)) {
                into.inlineSourceMaps.add(src);
                String decoded = decodeDataUri(mapRef);
                if (decoded != null) analyzeSourceMap(decoded, src, into);
            } else {
                into.sourceMapRefs.put(src, mapRef);
            }
        }

        scanStrings(text, src, into);
        scanGraphql(text, src, into);
        scanWebSockets(text, into);
        scanParams(text, into);
        scanSecrets(text, src, into);
    }

    /** Analyse every inline {@code <script>} block of an HTML page (JSON/template blocks included). */
    public static void analyzeHtml(String html, String pageUrl, Inventory into) {
        if (html == null || html.isEmpty() || into == null) return;
        String text = html.length() > MAX_SCRIPT_CHARS ? html.substring(0, MAX_SCRIPT_CHARS) : html;
        Matcher m = INLINE_SCRIPT.matcher(text);
        int i = 0;
        while (m.find()) {
            String body = m.group(1);
            if (body == null || body.trim().isEmpty()) continue;
            Matcher t = SCRIPT_TYPE.matcher(text.substring(m.start(), m.start(1))); // the opening tag only
            if (t.find()) {
                String type = t.group(1).toLowerCase(Locale.ROOT);
                // Templates and styles are not code; JSON blobs (Next.js data, import maps) are worth reading.
                if (type.contains("template") || type.contains("css")) continue;
            }
            analyzeScript(body, (pageUrl == null ? "" : pageUrl) + "#inline-" + (++i), into);
        }
    }

    /**
     * Analyse a source map: every entry of {@code sourcesContent} is read as a script.
     *
     * @return the number of original source files the map lists, or -1 when it is not a source map
     */
    public static int analyzeSourceMap(String mapJson, String mapUrl, Inventory into) {
        if (mapJson == null) return -1;
        try {
            String t = mapJson.trim();
            if (t.startsWith(")]}'")) t = t.substring(t.indexOf('\n') + 1); // XSSI guard prefix
            JSONObject map = new JSONObject(t);
            JSONArray sources = map.optJSONArray("sources");
            if (sources == null) return -1;
            JSONArray contents = map.optJSONArray("sourcesContent");
            if (contents != null && into != null) {
                int budget = MAX_SCRIPT_CHARS * 2;
                for (int i = 0; i < contents.length() && budget > 0; i++) {
                    String c = contents.optString(i, "");
                    if (c.isEmpty()) continue;
                    String name = i < sources.length() ? sources.optString(i, "") : "";
                    if (name.contains("node_modules/")) continue; // third-party code: noise, not the app
                    budget -= c.length();
                    analyzeScript(c, mapUrl + "!" + name, into);
                }
            }
            return sources.length();
        } catch (Exception e) {
            return -1;
        }
    }

    /** Field-name fragments worth showing a tester: privilege, ownership, money, workflow, debug switches. */
    private static final List<String> NOTABLE = Arrays.asList(
            "role", "admin", "permission", "privilege", "owner", "user", "account", "customer", "tenant", "org",
            "status", "state", "approved", "verified", "price", "amount", "balance", "credit", "discount", "fee",
            "debug", "internal", "test", "feature", "flag", "plan", "tier", "limit", "scope", "otp", "iban");

    /** The field names a tester should look at first, in the order found, at most {@code cap}. */
    public static List<String> notableParams(Set<String> params, int cap) {
        List<String> out = new ArrayList<>();
        if (params == null) return out;
        for (String p : params) {
            String l = p.toLowerCase(Locale.ROOT);
            for (String n : NOTABLE) {
                if (l.contains(n)) { out.add(p); break; }
            }
            if (out.size() >= cap) break;
        }
        return out;
    }

    /** Masked form of a secret: the first and last few characters only. */
    public static String mask(String v) {
        if (v == null || v.isEmpty()) return "";
        if (v.startsWith("-----BEGIN")) return v; // the header line holds no secret material
        int n = v.length();
        if (n >= 20) return v.substring(0, 4) + "…" + v.substring(n - 4) + " (" + n + ")";
        if (n >= 10) return v.substring(0, 2) + "…" + v.substring(n - 2) + " (" + n + ")";
        return "…(" + n + ")";
    }

    /**
     * True for a host that is internal or non-production: a private IP, an internal TLD, or a label such as
     * dev / uat / staging / test / qa / preprod.
     */
    public static boolean isInternalHost(String host) {
        if (host == null || host.isEmpty()) return false;
        String h = host.toLowerCase(Locale.ROOT);
        int colon = h.lastIndexOf(':');
        if (colon > 0 && h.indexOf(':') == colon) h = h.substring(0, colon);
        if (h.equals("localhost") || h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.")
                || h.matches("172\\.(1[6-9]|2\\d|3[01])\\..*") || h.startsWith("169.254.")) return true;
        if (h.matches(".*\\.(internal|local|localdomain|corp|intra|intranet|lan|svc|cluster\\.local)$")) return true;
        String[] labels = h.split("\\.");
        // The last label is the TLD: ".test" or ".dev" are public suffixes, not environment names.
        for (int i = 0; i < labels.length - 1; i++) {
            String label = labels[i];
            if (label.matches("(dev|develop|development|uat|stg|stage|staging|test|testing|qa|sit|preprod|pre-prod"
                    + "|preprd|int|internal|sandbox|local)(-?\\d{0,2})")) return true;
            if (label.matches("(dev|uat|stg|staging|test|qa|preprod|sit)-.*")
                    || label.matches(".*-(dev|uat|stg|staging|test|qa|preprod|sit)")) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------ scanners

    private static void scanStrings(String text, String src, Inventory into) {
        Matcher m = STRING_LIT.matcher(text);
        int consumedUntil = -1;
        while (m.find()) {
            if (m.start() < consumedUntil) continue; // a literal already joined into the previous path
            String raw = m.group(1) != null ? m.group(1) : m.group(2) != null ? m.group(2) : m.group(3);
            if (raw == null) continue;
            boolean template = m.group(3) != null;
            String value = raw.replace("\\/", "/");
            if (template) value = normaliseTemplate(value);
            int litEnd = m.end();
            if (value.startsWith("/") || value.startsWith("http") || RELATIVE_API.matcher(value).matches()) {
                Concat c = joinConcatenation(text, litEnd, value);
                value = c.value;
                if (c.end > litEnd) { litEnd = c.end; consumedUntil = c.end; }
            }
            String host = "";
            String path;
            Matcher abs = ABS_URL.matcher(value);
            if (abs.matches()) {
                host = abs.group(1).toLowerCase(Locale.ROOT);
                path = abs.group(2) == null ? "/" : abs.group(2);
                if (isInternalHost(host)) into.internalHosts.add(host);
                else into.otherHosts.add(host);
                if (path.equals("/")) continue;
            } else if (value.startsWith("/")) {
                path = value;
            } else if (RELATIVE_API.matcher(value).matches()) {
                path = "/" + value;
            } else {
                continue;
            }
            path = COLON_PARAM.matcher(path).replaceAll("/{$1}");
            if (!looksLikeEndpointPath(path)) continue;

            String method = methodAround(text, m.start(), litEnd);
            boolean apiLike = !method.isEmpty() || API_HINT.matcher(path).find();
            into.addEndpoint(new Endpoint(method, host, path, src, apiLike));
            Matcher q = QUERY_PARAM.matcher(path);
            while (q.find()) addParam(into, q.group(1));
        }
    }

    private static final class Concat {
        final String value; final int end;
        Concat(String value, int end) { this.value = value; this.end = end; }
    }

    /** {@code + id + '/block'} after a path literal: one expression, then optionally one more literal. */
    private static final Pattern CONCAT_PART = Pattern.compile(
            "\\s*\\+\\s*([A-Za-z_$][\\w$.]{0,60}(?:\\(\\s*[A-Za-z_$][\\w$.]{0,60}\\s*\\))?)"
                    + "(?:\\s*\\+\\s*(?:\"([^\"\\\\\\r\\n]{1,200})\"|'([^'\\\\\\r\\n]{1,200})'))?");

    /**
     * {@code '/api/cards/' + card.id + '/block'} → "/api/cards/{id}/block". Up to four joins; stops at anything
     * that is not "+ identifier [+ 'literal']" so ordinary string arithmetic elsewhere is left alone.
     */
    static Concat joinConcatenation(String text, int from, String value) {
        StringBuilder v = new StringBuilder(value);
        int pos = from;
        for (int i = 0; i < 4 && pos < text.length(); i++) {
            Matcher c = CONCAT_PART.matcher(text);
            c.region(pos, Math.min(text.length(), pos + 300));
            if (!c.lookingAt()) break;
            String expr = c.group(1);
            Matcher inner = Pattern.compile("\\(\\s*([A-Za-z_$][\\w$.]*)\\s*\\)$").matcher(expr);
            if (inner.find()) expr = inner.group(1);
            String name = expr.replaceAll(".*\\.", "").replaceAll("[^A-Za-z0-9_]", "");
            v.append('{').append(name.isEmpty() ? "param" : name).append('}');
            String next = c.group(2) != null ? c.group(2) : c.group(3);
            pos = c.end();
            if (next == null) break;
            v.append(next.replace("\\/", "/"));
        }
        return new Concat(v.toString(), pos);
    }

    /** `${base}/users/${id}` → "/users/{id}"; a leading expression (a base URL) is dropped. */
    static String normaliseTemplate(String v) {
        String s = v;
        Matcher lead = Pattern.compile("^\\$\\{[^}]{0,80}}").matcher(s);
        if (lead.find()) s = s.substring(lead.end());
        StringBuffer sb = new StringBuffer();
        Matcher e = TEMPLATE_EXPR.matcher(s);
        while (e.find()) {
            String inner = e.group().substring(2, e.group().length() - 1).trim();
            String name = inner.replaceAll(".*[.\\s]", "").replaceAll("[^A-Za-z0-9_]", "");
            if (name.isEmpty()) name = "param";
            e.appendReplacement(sb, Matcher.quoteReplacement("{" + name + "}"));
        }
        e.appendTail(sb);
        return sb.toString();
    }

    static boolean looksLikeEndpointPath(String path) {
        if (path.length() < 3 || path.length() > 200) return false;
        String noQuery = path.contains("?") ? path.substring(0, path.indexOf('?')) : path;
        if (!PATH_CHARS.matcher(path).matches()) return false;
        if (NOT_A_PATH.matcher(noQuery).find()) return false;
        if (STATIC_EXT.matcher(noQuery).find()) return false;
        if (noQuery.contains("/./") || noQuery.contains("/../") || noQuery.endsWith("/..")) return false;
        if (!noQuery.matches(".*[A-Za-z]{2}.*")) return false;
        // MIME types, date formats and regex fragments that slipped through.
        String l = noQuery.toLowerCase(Locale.ROOT);
        return !(l.startsWith("/application/") || l.startsWith("/text/") || l.startsWith("/image/"));
    }

    private static String methodAround(String text, int litStart, int litEnd) {
        String before = text.substring(Math.max(0, litStart - 60), litStart);
        Matcher b = METHOD_CALL_BEFORE.matcher(before);
        if (b.find()) return b.group(1).toUpperCase(Locale.ROOT);
        // Only the same call / object: stop at the first ';' or ')' after the literal, and at the last one
        // before it, so a neighbouring call's options are never read as this endpoint's method.
        String after = text.substring(litEnd, Math.min(text.length(), litEnd + 160));
        after = after.substring(0, firstOf(after, ';', ')'));
        Matcher a = METHOD_PROP_NEAR.matcher(after);
        if (a.find()) return a.group(1).toUpperCase(Locale.ROOT);
        String beforeWide = text.substring(Math.max(0, litStart - 160), litStart);
        beforeWide = beforeWide.substring(Math.max(beforeWide.lastIndexOf(';'), beforeWide.lastIndexOf(')')) + 1);
        Matcher a2 = METHOD_PROP_NEAR.matcher(beforeWide);
        String last = "";
        while (a2.find()) last = a2.group(1).toUpperCase(Locale.ROOT);
        return last;
    }

    private static int firstOf(String s, char a, char b) {
        int i = s.indexOf(a), j = s.indexOf(b);
        if (i < 0) return j < 0 ? s.length() : j;
        return j < 0 ? i : Math.min(i, j);
    }

    private static void scanGraphql(String text, String src, Inventory into) {
        Matcher m = GRAPHQL_OP.matcher(text);
        while (m.find()) {
            String key = m.group(1) + " " + m.group(2);
            if (!into.graphql.containsKey(key) && into.graphql.size() < 500) {
                into.graphql.put(key, new GraphqlOp(m.group(1), m.group(2), src));
            }
        }
    }

    private static void scanWebSockets(String text, Inventory into) {
        Matcher m = WS_URL.matcher(text);
        while (m.find() && into.webSockets.size() < 100) into.webSockets.add(m.group());
    }

    /** Words that make an object key worth knowing even outside a request body: privilege, ownership, money. */
    private static final Set<String> SENSITIVE_KEY_WORDS = new HashSet<>(Arrays.asList(
            "admin", "role", "roles", "permission", "permissions", "privilege", "privileges", "owner", "tenant",
            "approved", "verified", "price", "amount", "balance", "credit", "discount", "debug", "internal", "plan",
            "tier", "iban", "limit", "superuser", "staff", "scope", "scopes"));
    private static final Set<String> OWNER_ID_HEADS = new HashSet<>(Arrays.asList(
            "user", "customer", "account", "owner", "tenant", "org", "organization", "member", "client"));

    /** {@code isAdmin}, {@code customerNo}, {@code daily_limit} — keys a tester would try as hidden parameters. */
    static boolean isSensitiveKey(String key) {
        String[] w = key.replaceAll("([a-z0-9])([A-Z])", "$1_$2").toLowerCase(Locale.ROOT).split("_+");
        for (String x : w) if (SENSITIVE_KEY_WORDS.contains(x)) return true;
        if (w.length == 2 && OWNER_ID_HEADS.contains(w[0]) && (w[1].equals("id") || w[1].equals("no")
                || w[1].equals("number") || w[1].equals("uuid"))) return true;
        return false;
    }

    private static void scanParams(String text, Inventory into) {
        Matcher any = OBJECT_KEY.matcher(text);
        while (any.find()) {
            if (isSensitiveKey(any.group(1))) addParam(into, any.group(1));
        }
        Matcher a = APPEND_PARAM.matcher(text);
        while (a.find()) addParam(into, a.group(1));
        Matcher p = PARAMS_OBJECT.matcher(text);
        while (p.find()) {
            Matcher k = OBJECT_KEY.matcher(p.group(1));
            while (k.find()) addParam(into, k.group(1));
        }
    }

    private static final Set<String> PARAM_NOISE = new HashSet<>(Arrays.asList(
            "headers", "method", "url", "data", "body", "params", "then", "catch", "default", "function", "return",
            "true", "false", "null", "undefined", "this", "length", "value", "type", "key", "name", "id"));

    private static void addParam(Inventory into, String name) {
        if (name == null || name.isEmpty() || into.params.size() >= MAX_PARAMS) return;
        if (PARAM_NOISE.contains(name.toLowerCase(Locale.ROOT)) && !name.equals("id")) return;
        into.params.add(name);
    }

    private static void scanSecrets(String text, String src, Inventory into) {
        for (SecretRule r : SECRET_RULES) {
            Matcher m = r.pattern.matcher(text);
            while (m.find()) {
                String v = m.group(r.group);
                String l = v.toLowerCase(Locale.ROOT);
                if (l.contains("example") || l.contains("xxxxx")) continue; // documentation keys (AKIA…EXAMPLE)
                String before = text.substring(Math.max(0, m.start(r.group) - 80), m.start(r.group));
                Matcher n = ASSIGNED_NAME.matcher(before);
                addSecret(into, r.kind, v, r.severity, src, n.find() ? n.group(1) : null);
            }
        }
        Matcher g = GENERIC_SECRET.matcher(text);
        while (g.find()) {
            String name = g.group(1);
            String value = g.group(2);
            if (notSecretName(name) || isPlaceholder(value) || looksLikeNonSecret(value)) continue;
            addSecret(into, "Generic secret", value, "Medium", src, name);
        }
    }

    /** The name a literal is assigned to, read from the text just before it: {@code AWS_KEY = '} → AWS_KEY. */
    private static final Pattern ASSIGNED_NAME = Pattern.compile("([A-Za-z_$][\\w$]{0,60})[\"']?\\s*[:=]\\s*[\"'`]$");

    private static void addSecret(Inventory into, String kind, String value, String severity, String src, String name) {
        if (value == null || into.secrets.size() >= 200) return;
        String masked = mask(value);
        String key = kind + "|" + masked;
        if (!into.secrets.containsKey(key)) into.secrets.put(key, new Secret(kind, masked, severity, src, name));
    }

    static boolean isPlaceholder(String v) {
        String l = v.toLowerCase(Locale.ROOT);
        for (String h : PLACEHOLDER_HINTS) if (l.contains(h)) return true;
        return v.chars().distinct().count() <= 3; // "aaaaaaaa", "********"
    }

    /** Values that are assigned to a "token"/"password" name but are not secrets: i18n keys, selectors, routes. */
    private static boolean looksLikeNonSecret(String v) {
        if (v.matches("\\d+")) return true;                            // lengths, codes
        if (v.startsWith("/") || v.startsWith("#") || v.startsWith(".") || v.contains("://")) return true;
        if (v.matches("[a-z]+([._-][a-z]+)+")) return true;            // "auth.password.label", "password-input"
        if (v.matches("[A-Z][A-Z0-9_]+")) return true;                 // "ACCESS_TOKEN" (a storage key name)
        if (!v.matches(".*\\d.*") && v.matches("[A-Za-z_ -]+")) return true; // plain words
        return false;
    }

    private static String decodeDataUri(String uri) {
        try {
            int comma = uri.indexOf(',');
            if (comma < 0) return null;
            String meta = uri.substring(0, comma).toLowerCase(Locale.ROOT);
            String data = uri.substring(comma + 1);
            if (data.length() > MAX_SCRIPT_CHARS * 2) return null;
            if (meta.contains(";base64")) {
                return new String(Base64.getDecoder().decode(data.trim()), StandardCharsets.UTF_8);
            }
            return java.net.URLDecoder.decode(data, "UTF-8");
        } catch (Exception e) {
            return null;
        }
    }
}
