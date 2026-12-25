package burp.playbook;

import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IParameter;
import burp.IRequestInfo;
import burp.Settings;
import burp.authz.OwnershipOracle;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Decides which specialized playbooks are worth running against a given endpoint.
 *
 * {@link #eligible} applies the mode-independent gates (focus toggle, requires-sessions,
 * multi-step seed cap). {@link #heuristicFilter} narrows that set using cheap request
 * signals (no LLM). The orchestrator picks: "all" → eligible; "heuristic" →
 * heuristicFilter(eligible); "ai" → an LLM triage over eligible.
 *
 * @author Zahid Eroglu
 */
public class PlaybookRouter {

    private static final Set<String> ID_NAMES = new HashSet<>(Arrays.asList(
            "id", "user", "userid", "user_id", "uid", "account", "accountid", "account_id",
            "customer", "customerid", "customer_id", "order", "orderid", "order_id",
            "invoice", "doc", "docid", "file", "fileid", "pid", "objectid", "object_id"));

    private static final Set<String> ECON_NAMES = new HashSet<>(Arrays.asList(
            "price", "amount", "qty", "quantity", "total", "cost", "discount", "coupon",
            "voucher", "balance", "credit", "role", "isadmin", "admin", "status", "state",
            "approved", "verified", "isverified", "permission", "scope"));

    /** A JWT anywhere in the raw request (Authorization, Cookie, custom header, or body):
     *  header.payload both base64url-encoded JSON ("eyJ..."), with an optional signature
     *  (empty for alg:none). Strong, low-FP signal. */
    private static final java.util.regex.Pattern JWT_RE = java.util.regex.Pattern.compile(
            "eyJ[A-Za-z0-9_-]{6,}\\.eyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]*");

    private final IExtensionHelpers helpers;
    private final Settings settings;
    private final boolean haveSessions;

    public PlaybookRouter(IExtensionHelpers helpers, Settings settings, boolean haveSessions) {
        this.helpers = helpers;
        this.settings = settings;
        this.haveSessions = haveSessions;
    }

    /** True if the request carries a JWT in ANY header (Authorization/Cookie/custom) or the body.
     *  The auth-jwt playbook is skipped on endpoints with no token to forge/tamper — so the JWT
     *  agent only runs against history requests that actually use a JWT. */
    public static boolean requestHasJwt(IHttpRequestResponse msg) {
        if (msg == null || msg.getRequest() == null) return false;
        try {
            return JWT_RE.matcher(new String(msg.getRequest(), "UTF-8")).find();
        } catch (Exception e) {
            return false;
        }
    }

    /** Mode-independent eligibility: focus toggle + requires-sessions + multi-step seed cap. */
    public List<Playbook> eligible(PlaybookLibrary lib, int seedIndex) {
        List<Playbook> out = new ArrayList<>();
        for (Playbook p : lib.all()) {
            if (!focusEnabled(p)) continue;
            if (p.requiresSessions && !haveSessions) continue;
            if ("multistep-chain".equals(p.id) && seedIndex >= 3) continue; // K=3 seed cap
            out.add(p);
        }
        // Faz 3: run in the agreed depth priority — access-control/BOLA first, then multi-step chains,
        // then business logic, then auth/JWT. Earlier playbooks claim the step/token budget first.
        out.sort((a, b) -> Integer.compare(priority(a.id), priority(b.id)));
        return out;
    }

    /** Lower = runs first. Mirrors the agreed depth priority: BOLA > multi-step > business-logic > auth. */
    private static int priority(String id) {
        if (id == null) return 50;
        switch (id) {
            case "access-control-idor": return 0;
            case "bola-multisession":   return 1;
            case "multistep-chain":     return 2;
            case "business-logic":      return 3;
            case "mass-assignment":     return 4;
            case "auth-jwt":            return 5;
            case "oauth":               return 6;
            case "ssrf":                return 7;
            case "graphql":             return 8;
            case "file-upload":         return 9;
            case "race-condition":      return 10;
            case "api-security":        return 11;
            case "cache-deception":     return 12;
            default:                    return 50; // custom playbooks last
        }
    }

    /** Narrow an eligible set to playbooks whose signals appear on this endpoint. */
    public List<Playbook> heuristicFilter(List<Playbook> eligible, IRequestInfo ri, IHttpRequestResponse msg) {
        Set<String> s = signals(ri, msg);
        List<Playbook> out = new ArrayList<>();
        for (Playbook p : eligible) {
            if (matches(p, s)) out.add(p);
        }
        // Never return empty for an input-bearing endpoint: fall back to business-logic if present.
        if (out.isEmpty() && s.contains(SIG_BODY)) {
            for (Playbook p : eligible) {
                if ("business-logic".equals(p.id)) { out.add(p); break; }
            }
        }
        return out;
    }

    /** Hard, mode-independent precondition filter: keep only playbooks whose required signal is present
     *  on this request (same match as {@link #heuristicFilter}, applied in EVERY router mode so a playbook
     *  never runs with nothing to test — no JWT / no id / no body|econ → skip). */
    public List<Playbook> applyPreconditions(List<Playbook> chosen, IRequestInfo ri, IHttpRequestResponse msg) {
        if (chosen == null || chosen.isEmpty()) return chosen;
        Set<String> s = signals(ri, msg);
        List<Playbook> out = new ArrayList<>(chosen.size());
        for (Playbook p : chosen) {
            if (matches(p, s)) out.add(p);
        }
        return out;
    }

    /**
     * Drop the skills that need a state-changing request (file upload, race condition, any skill whose
     * {@code when:} names {@code write} or {@code multipart}) from a read-only (safe-mode) run: there every
     * such request is refused, so they would only spend model calls.
     */
    public static List<Playbook> dropStateChanging(List<Playbook> chosen) {
        if (chosen == null) return null;
        List<Playbook> out = new ArrayList<>(chosen.size());
        for (Playbook p : chosen) {
            if (!needsStateChange(p)) out.add(p);
        }
        return out;
    }

    static boolean needsStateChange(Playbook p) {
        if (p == null) return false;
        if (!p.when.isEmpty()) return p.when.contains(SIG_WRITE) || p.when.contains(SIG_MULTIPART);
        return "file-upload".equals(p.id) || "race-condition".equals(p.id);
    }

    /** Whether {@code p} is worth running on a request with these signals. */
    static boolean matches(Playbook p, Set<String> s) {
        if (!p.when.isEmpty()) {
            if (p.when.contains("any")) return true;
            for (String w : p.when) if (s.contains(w)) return true;
            return false;
        }
        switch (p.id) {
            case "auth-jwt":            return s.contains(SIG_JWT);   // real JWT in the request, not just any auth header
            case "access-control-idor": return s.contains(SIG_ID);
            case "bola-multisession":   return s.contains(SIG_ID);    // requires-sessions gated in eligible()
            case "business-logic":      return s.contains(SIG_BODY) || s.contains(SIG_ECON);
            case "mass-assignment":     return s.contains(SIG_BODY);
            case "multistep-chain":     return true;                  // seed-capped in eligible()
            case "ssrf":                return s.contains(SIG_URL_PARAM);
            case "graphql":             return s.contains(SIG_GRAPHQL);
            case "oauth":               return s.contains(SIG_OAUTH);
            case "file-upload":         return s.contains(SIG_MULTIPART);
            case "race-condition":      return s.contains(SIG_WRITE);
            // Both need TWO signals, which a when: line (any-of) cannot say.
            case "api-security":        return s.contains(SIG_API) && s.contains(SIG_AUTH);
            case "cache-deception":     return s.contains(SIG_CACHE) && s.contains(SIG_AUTH) && !s.contains(SIG_WRITE);
            default:                    return true;                  // user skills without when: every endpoint
        }
    }

    private boolean focusEnabled(Playbook p) {
        String fk = p.focusKey == null ? "" : p.focusKey;
        switch (fk) {
            case "accessControl": return settings.isAgentFocusAccessControl();
            case "businessLogic": return settings.isAgentFocusBusinessLogic();
            case "authJwt":       return settings.isAgentFocusAuthJwt();
            case "multiStep":     return settings.isAgentFocusMultiStep();
            default:              return true; // blank/unknown focus → always eligible
        }
    }

    // ----- signal extraction ----------------------------------------------

    /** Request signals a skill's {@code when:} line can name. */
    public static final String SIG_AUTH = "auth";
    public static final String SIG_JWT = "jwt";
    public static final String SIG_ID = "id";
    public static final String SIG_BODY = "body";
    public static final String SIG_ECON = "econ";
    public static final String SIG_WRITE = "write";
    public static final String SIG_URL_PARAM = "url-param";
    public static final String SIG_GRAPHQL = "graphql";
    public static final String SIG_MULTIPART = "multipart";
    public static final String SIG_OAUTH = "oauth";
    /** An API call: an /api/, /rest/ or /vN/ path segment, or a JSON request/Accept type. */
    public static final String SIG_API = "api";
    /** The captured RESPONSE came through a cache or CDN (X-Cache, CF-Cache-Status, Age, Via: varnish …). */
    public static final String SIG_CACHE = "cache";

    private static final java.util.regex.Pattern API_PATH = java.util.regex.Pattern.compile(
            "(^|/)(api|rest|v\\d{1,2})(/|$)");

    /** Response header names that only a cache or CDN adds. */
    private static final Set<String> CACHE_HEADERS = new HashSet<>(Arrays.asList(
            "x-cache", "x-cache-status", "x-cache-hits", "cf-cache-status", "age", "x-varnish",
            "akamai-cache-status", "x-akamai-cache-status", "cdn-cache-control", "x-proxy-cache",
            "x-fastly-cache-status", "x-served-by", "x-cdn"));

    private static final Set<String> URL_NAMES = new HashSet<>(Arrays.asList(
            "url", "uri", "link", "href", "src", "source", "image", "img", "imageurl", "image_url", "avatar",
            "avatar_url", "icon", "feed", "rss", "webhook", "webhook_url", "callback", "callback_url", "hook",
            "redirect", "redirect_url", "return", "return_url", "returnurl", "next", "dest", "destination",
            "target", "host", "domain", "site", "proxy", "fetch", "load", "import", "template", "preview",
            "pdf", "endpoint", "server"));

    private static final Set<String> OAUTH_NAMES = new HashSet<>(Arrays.asList(
            "redirect_uri", "client_id", "response_type", "code_challenge", "code_verifier", "grant_type",
            "response_mode", "id_token_hint"));

    private static final java.util.regex.Pattern OAUTH_PATH = java.util.regex.Pattern.compile(
            "/(oauth2?|openid|connect|authorize|\\.well-known/openid-configuration)(/|$)");

    /** One request parameter for {@link #computeSignals}: name, decoded value, Burp parameter type. */
    public static final class Param {
        final String name;
        final String value;
        final byte type;

        public Param(String name, String value, byte type) {
            this.name = name == null ? "" : name;
            this.value = value == null ? "" : value;
            this.type = type;
        }
    }

    private Set<String> signals(IRequestInfo ri, IHttpRequestResponse msg) {
        try {
            List<Param> params = new ArrayList<>();
            for (IParameter pr : ri.getParameters()) {
                String v = pr.getValue();
                try { v = helpers.urlDecode(v); } catch (Exception ignore) { }
                params.add(new Param(pr.getName(), v, pr.getType()));
            }
            String raw = (msg == null || msg.getRequest() == null) ? ""
                    : new String(msg.getRequest(), java.nio.charset.StandardCharsets.ISO_8859_1);
            String body = raw.length() > ri.getBodyOffset() ? raw.substring(ri.getBodyOffset()) : "";
            String path = ri.getUrl().getPath() == null ? "" : ri.getUrl().getPath();
            List<String> respHeaders = null;
            if (msg != null && msg.getResponse() != null) {
                try { respHeaders = helpers.analyzeResponse(msg.getResponse()).getHeaders(); }
                catch (Exception ignore) { }
            }
            return computeSignals(ri.getMethod(), path, ri.getHeaders(), params, raw, body, respHeaders);
        } catch (Exception e) {
            return new HashSet<>();
        }
    }

    /**
     * The signals present on one request. Pure, so it is unit-tested without Burp.
     *
     * @param raw  the whole request as text (for the JWT search)
     * @param body the request body as text
     */
    public static Set<String> computeSignals(String method, String path, List<String> headers,
                                             List<Param> params, String raw, String body) {
        return computeSignals(method, path, headers, params, raw, body, null);
    }

    /**
     * As above, plus the captured response's headers (null when there is no response), which decide
     * {@link #SIG_CACHE}.
     */
    public static Set<String> computeSignals(String method, String path, List<String> headers,
                                             List<Param> params, String raw, String body,
                                             List<String> responseHeaders) {
        Set<String> s = new HashSet<>();
        if (isCached(responseHeaders)) s.add(SIG_CACHE);
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        String p = path == null ? "" : path.toLowerCase(Locale.ROOT);
        String b = body == null ? "" : body;
        boolean write = !m.isEmpty() && !m.equals("GET") && !m.equals("HEAD") && !m.equals("OPTIONS");
        if (write) s.add(SIG_WRITE);

        String contentType = "";
        if (headers != null) {
            for (String h : headers) {
                String l = h == null ? "" : h.toLowerCase(Locale.ROOT);
                if (l.startsWith("authorization:") || l.startsWith("cookie:") || l.startsWith("x-auth-token:")
                        || l.startsWith("x-api-key:")) s.add(SIG_AUTH);
                if (l.startsWith("content-type:")) contentType = l.substring(13).trim();
                if (l.startsWith("accept:") && l.contains("json")) s.add(SIG_API);
            }
        }
        if (raw != null && JWT_RE.matcher(raw).find()) s.add(SIG_JWT);

        for (String seg : p.split("/")) {
            if (seg.matches("\\d{1,}") || seg.matches("[0-9a-f]{8}-[0-9a-f-]{12,}")) { s.add(SIG_ID); break; }
        }
        if (contentType.startsWith("multipart/form-data")) s.add(SIG_MULTIPART);
        if (contentType.contains("json") || API_PATH.matcher(p).find()) s.add(SIG_API);
        if (p.contains("graphql") || looksLikeGraphqlBody(b)) s.add(SIG_GRAPHQL);
        if (OAUTH_PATH.matcher(p).find()) s.add(SIG_OAUTH);

        if (params != null) {
            for (Param pr : params) {
                String name = pr.name.toLowerCase(Locale.ROOT);
                if (pr.type == IParameter.PARAM_BODY || pr.type == IParameter.PARAM_JSON
                        || pr.type == IParameter.PARAM_XML) {
                    if (write) s.add(SIG_BODY);
                }
                if (ID_NAMES.contains(name) || OwnershipOracle.isAccountOwnershipParam(name)) s.add(SIG_ID);
                if (ECON_NAMES.contains(name)) s.add(SIG_ECON);
                if (OAUTH_NAMES.contains(name)) s.add(SIG_OAUTH);
                if (pr.type != IParameter.PARAM_COOKIE && looksLikeUrlParam(name, pr.value)) s.add(SIG_URL_PARAM);
                if (name.equals("query") && looksLikeGraphqlQuery(pr.value)) s.add(SIG_GRAPHQL);
                if (pr.type == IParameter.PARAM_MULTIPART_ATTR && name.equals("filename")) s.add(SIG_MULTIPART);
            }
        }
        return s;
    }

    /** True when the response headers show a cache or CDN in front of the origin. */
    static boolean isCached(List<String> responseHeaders) {
        if (responseHeaders == null) return false;
        for (String h : responseHeaders) {
            if (h == null) continue;
            int c = h.indexOf(':');
            if (c <= 0) continue;
            String name = h.substring(0, c).trim().toLowerCase(Locale.ROOT);
            String value = h.substring(c + 1).trim().toLowerCase(Locale.ROOT);
            if (CACHE_HEADERS.contains(name)) return true;
            if (name.equals("via") && (value.contains("varnish") || value.contains("cloudfront")
                    || value.contains("akamai") || value.contains("squid"))) return true;
            if (name.equals("server") && (value.contains("cloudflare") || value.contains("akamaighost")
                    || value.contains("cloudfront"))) return true;
        }
        return false;
    }

    /** A parameter that carries a URL the server might fetch: a URL-like name, or a value that is a URL. */
    public static boolean looksLikeUrlParam(String name, String value) {
        String n = name == null ? "" : name.toLowerCase(Locale.ROOT);
        String v = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
        if (v.startsWith("http://") || v.startsWith("https://") || v.startsWith("//")
                || v.startsWith("ftp://") || v.startsWith("file:")) return true;
        if (!URL_NAMES.contains(n)) return false;
        // A URL-ish name with a value that could be a host or path; ignore flags like next=2 or target=_blank.
        return !v.isEmpty() && (v.contains(".") || v.contains("/")) && !v.matches("\\d+");
    }

    static boolean looksLikeGraphqlQuery(String v) {
        if (v == null) return false;
        String t = v.trim();
        return t.startsWith("{") || t.startsWith("query") || t.startsWith("mutation") || t.startsWith("subscription");
    }

    static boolean looksLikeGraphqlBody(String body) {
        if (body == null || body.isEmpty()) return false;
        String t = body.trim();
        if (!(t.startsWith("{") || t.startsWith("["))) return false;
        return t.matches("(?s).*\"query\"\\s*:\\s*\"\\s*(\\{|query|mutation|subscription).*");
    }

    private String header(IRequestInfo ri, String name) {
        String n = name.toLowerCase(java.util.Locale.ROOT) + ":";
        for (String h : ri.getHeaders()) {
            if (h.toLowerCase(java.util.Locale.ROOT).startsWith(n)) {
                int c = h.indexOf(':');
                return c >= 0 ? h.substring(c + 1).trim() : "";
            }
        }
        return null;
    }
}
