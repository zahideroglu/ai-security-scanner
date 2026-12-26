package burp.recon;

import burp.Finding;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IRequestInfo;
import burp.IResponseInfo;
import burp.authz.AccessOracle;
import burp.engine.AgentRequestGuard;
import burp.engine.RunControl;
import burp.engine.SharedRateLimiter;
import burp.engine.StageListener;
import burp.i18n.I18n;
import burp.recon.JsAnalyzer.Endpoint;
import burp.recon.JsAnalyzer.Inventory;
import burp.scan.EndpointKey;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintWriter;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * JS analysis for one target host, on the calling thread:
 * <ol>
 *   <li><b>Passive</b> — every script, page and source map already in the proxy history / site map of the
 *       host (and its sibling hosts, e.g. a static CDN under the same domain) goes through
 *       {@link JsAnalyzer}. Nothing is sent.</li>
 *   <li><b>Source maps</b> — at most {@link #MAX_SOURCE_MAPS} GETs for in-scope scripts' {@code .map} files.
 *       An exposed map is a finding and its original sources are analysed too.</li>
 *   <li><b>Endpoint verification</b> — at most {@link #MAX_VERIFY} read-only GETs for API endpoints the code
 *       references but the history has never seen, sent with the user's own session headers. The ones that
 *       exist are added to Burp's site map, which is where every later step picks its targets from.</li>
 * </ol>
 * Every request goes through the shared rate limiter and WAF breaker, the agent request guard (same host, no
 * logout, read methods only) and Burp's scope.
 *
 * @author Zahid Eroglu
 */
public final class JsSurfaceScanner {

    public static final int MAX_SOURCE_MAPS = 10;
    public static final int MAX_VERIFY = 30;
    /** Scripts read per run (unique URLs). */
    static final int MAX_SCRIPTS = 400;
    private static final int MAX_BODY_BYTES = 8 * 1024 * 1024;

    /** Path words that suggest a GET could still change something: such endpoints are listed, never sent. */
    private static final Set<String> ACTION_WORDS = new HashSet<>(Arrays.asList(
            "delete", "remove", "destroy", "purge", "drop", "logout", "logoff", "signout", "revoke", "cancel",
            "approve", "reject", "confirm", "transfer", "pay", "payment", "send", "reset", "disable", "enable",
            "activate", "deactivate", "unsubscribe", "subscribe", "execute", "exec", "run", "trigger", "submit",
            "update", "create", "add", "set", "save", "import", "upload", "restore", "rollback", "block", "unblock",
            "lock", "unlock", "close", "terminate", "kill", "flush", "clear", "mark", "accept", "decline"));

    /** True when a word of the path (split on / _ . - and camelCase) is an action verb. */
    static boolean hasActionWord(String path) {
        String words = stripQuery(path).replaceAll("([a-z0-9])([A-Z])", "$1 $2").toLowerCase(Locale.ROOT);
        for (String w : words.split("[/_.\\-\\s]+")) {
            if (ACTION_WORDS.contains(w)) return true;
        }
        return false;
    }

    /** Result of one run. */
    public static final class Outcome {
        public final Inventory inventory = new Inventory();
        /** Findings with the message each one belongs to (the script or the source map). */
        public final List<Finding> findings = new ArrayList<>();
        public final List<IHttpRequestResponse> findingMessages = new ArrayList<>();
        /** Endpoints from JS that answered and were added to the site map. */
        public final List<IHttpRequestResponse> verified = new ArrayList<>();
        public final List<String> exposedMaps = new ArrayList<>();
        public int mapRequests;
        public int verifyRequests;
        /** Scripts that could not be read (e.g. brotli-compressed bodies). */
        public int unreadable;
        /** API endpoints from JS that are new to the history (verified or not). */
        public int newApiEndpoints;
    }

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;
    private final SharedRateLimiter limiter;
    private final PrintWriter stdout;

    public JsSurfaceScanner(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers, SharedRateLimiter limiter,
                            PrintWriter stdout) {
        this.callbacks = callbacks;
        this.helpers = helpers;
        this.limiter = limiter;
        this.stdout = stdout;
    }

    // ------------------------------------------------------------------ run

    public Outcome run(IHttpRequestResponse seed, boolean sendRequests, StageListener l) {
        Outcome out = new Outcome();
        messages.clear();
        URL seedUrl = helpers.analyzeRequest(seed).getUrl();
        String host = seedUrl.getHost().toLowerCase(Locale.ROOT);
        String domain = baseDomain(host);

        // ---- 1. passive: read what is already captured
        List<IHttpRequestResponse> all = new ArrayList<>();
        IHttpRequestResponse[] ph = callbacks.getProxyHistory();
        IHttpRequestResponse[] sm = callbacks.getSiteMap(seedUrl.getProtocol() + "://" + seedUrl.getHost());
        if (sm != null) all.addAll(Arrays.asList(sm));
        if (ph != null) all.addAll(Arrays.asList(ph));

        Map<String, IHttpRequestResponse> scriptByUrl = new LinkedHashMap<>();
        Set<String> mapUrlsSeen = new HashSet<>();
        Set<String> observedKeys = new HashSet<>();
        Set<String> readPages = new HashSet<>();
        IHttpRequestResponse sessionTemplate = null;

        for (IHttpRequestResponse m : all) {
            if (RunControl.stopped(l)) return out;
            if (m == null || m.getRequest() == null) continue;
            IRequestInfo ri;
            try { ri = helpers.analyzeRequest(m); } catch (Exception e) { continue; }
            String h = ri.getUrl().getHost().toLowerCase(Locale.ROOT);
            if (!h.equals(host) && !baseDomain(h).equals(domain)) continue;
            String path = ri.getUrl().getPath() == null ? "/" : ri.getUrl().getPath();
            if (h.equals(host)) {
                observedKeys.add(EndpointKey.of("GET", path));
                observedKeys.add(EndpointKey.of(ri.getMethod(), path));
                if ("GET".equalsIgnoreCase(ri.getMethod()) && hasSession(ri.getHeaders())) sessionTemplate = m;
            }
            if (m.getResponse() == null) continue;
            String url = urlNoQuery(ri.getUrl());
            String lowerPath = path.toLowerCase(Locale.ROOT);
            IResponseInfo resp;
            try { resp = helpers.analyzeResponse(m.getResponse()); } catch (Exception e) { continue; }
            String ctype = header(resp.getHeaders(), "content-type").toLowerCase(Locale.ROOT);
            boolean isMap = lowerPath.endsWith(".map");
            boolean isJs = !isMap && (lowerPath.endsWith(".js") || lowerPath.endsWith(".mjs")
                    || ctype.contains("javascript") || ctype.contains("ecmascript"));
            boolean isHtml = !isJs && !isMap && ctype.contains("text/html") && h.equals(host);
            if (!isJs && !isMap && !isHtml) continue;
            if (isJs && (scriptByUrl.containsKey(url) || scriptByUrl.size() >= MAX_SCRIPTS)) continue;
            if (isHtml && (!readPages.add(url) || readPages.size() > 60)) continue;
            if (isMap && !mapUrlsSeen.add(url)) continue;

            String body = body(m.getResponse(), resp);
            if (body == null) { out.unreadable++; continue; }
            if (isJs) {
                scriptByUrl.put(url, m);
                JsAnalyzer.analyzeScript(body, url, out.inventory);
            } else if (isHtml) {
                addMessageFor(url, m);
                JsAnalyzer.analyzeHtml(body, url, out.inventory);
            } else if (resp.getStatusCode() == 200 && JsAnalyzer.analyzeSourceMap(body, url, out.inventory) >= 0) {
                out.exposedMaps.add(url);
                addMessageFor(url, m);
            }
        }

        // ---- 2. source maps (a few static-file GETs)
        if (sendRequests) {
            for (String mapUrl : sourceMapCandidates(scriptByUrl.keySet(), out.inventory.sourceMapRefs, mapUrlsSeen)) {
                if (RunControl.stopped(l) || out.mapRequests >= MAX_SOURCE_MAPS) break;
                IHttpRequestResponse script = scriptFor(mapUrl, scriptByUrl);
                IHttpRequestResponse rr = fetchStatic(mapUrl, script);
                if (rr == null) continue;
                out.mapRequests++;
                String body = rr.getResponse() == null ? null : body(rr.getResponse(), helpers.analyzeResponse(rr.getResponse()));
                int status = rr.getResponse() == null ? 0 : helpers.analyzeResponse(rr.getResponse()).getStatusCode();
                if (status == 200 && body != null && JsAnalyzer.analyzeSourceMap(body, mapUrl, out.inventory) >= 0) {
                    out.exposedMaps.add(mapUrl);
                    addMessageFor(mapUrl, rr);
                    if (l != null) l.siteLog(I18n.t("js.log.mapExposed", mapUrl));
                }
            }
        }

        // ---- 3. endpoints from JS that the history has never seen
        List<Endpoint> fresh = new ArrayList<>();
        for (Endpoint e : out.inventory.endpoints()) {
            if (!e.apiLike) continue;
            if (!e.host.isEmpty() && !e.host.equals(host)) continue;
            if (observedKeys.contains(EndpointKey.of(e.method.isEmpty() ? "GET" : e.method, stripQuery(e.path)))) continue;
            fresh.add(e);
        }
        out.newApiEndpoints = fresh.size();
        if (sendRequests) {
            verify(seed, host, selectForVerification(fresh, MAX_VERIFY), sessionTemplate, out, l);
        }

        buildFindings(seedUrl, host, scriptByUrl, out);
        return out;
    }

    // ------------------------------------------------------------------ selection (pure, tested)

    /**
     * Which JS endpoints may be verified with a GET: concrete paths (no {placeholder}), method unknown or GET,
     * no logout and no action word that could make a GET change state. GET-confirmed ones first.
     */
    public static List<Endpoint> selectForVerification(List<Endpoint> fresh, int cap) {
        List<Endpoint> known = new ArrayList<>(), unknown = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Endpoint e : fresh) {
            if (e.templated()) continue;
            if (!e.method.isEmpty() && !e.method.equals("GET")) continue;
            String p = stripQuery(e.path);
            if (AccessOracle.endsSession(p) || hasActionWord(p)) continue;
            if (!seen.add(EndpointKey.of("GET", p))) continue;
            (e.method.isEmpty() ? unknown : known).add(e);
        }
        List<Endpoint> out = new ArrayList<>(known);
        out.addAll(unknown);
        return out.size() > cap ? new ArrayList<>(out.subList(0, cap)) : out;
    }

    /** Source maps to try: declared references first, then "script.js.map" guesses. Already-seen maps skipped. */
    static List<String> sourceMapCandidates(Set<String> scripts, Map<String, String> refs, Set<String> seen) {
        LinkedHashSet<String> declared = new LinkedHashSet<>(), guessed = new LinkedHashSet<>();
        for (String s : scripts) {
            String ref = refs.get(s);
            String resolved = ref == null ? null : resolve(s, ref);
            if (resolved != null) declared.add(resolved);
            else if (ref == null && !isThirdPartyBundle(s)) guessed.add(s + ".map");
        }
        List<String> out = new ArrayList<>();
        for (String u : declared) if (!seen.contains(u)) out.add(u);
        for (String u : guessed) if (!seen.contains(u) && !out.contains(u)) out.add(u);
        return out;
    }

    /** Vendor / polyfill bundles rarely carry app code: not worth a guessed request. */
    private static boolean isThirdPartyBundle(String url) {
        String l = url.toLowerCase(Locale.ROOT);
        return l.contains("vendor") || l.contains("polyfill") || l.contains("jquery") || l.contains("/lib/")
                || l.contains("gtm") || l.contains("analytics") || l.contains("recaptcha") || l.contains(".min.js");
    }

    static String resolve(String base, String ref) {
        try {
            if (ref.startsWith("data:")) return null;
            String u = new URL(new URL(base), ref).toString();
            int q = u.indexOf('?');
            return q >= 0 ? u.substring(0, q) : u;
        } catch (Exception e) {
            return null;
        }
    }

    /** Registrable-ish domain: the last two labels, three for "com.tr" / "co.uk" style suffixes. */
    static String baseDomain(String host) {
        if (host == null) return "";
        String h = host.toLowerCase(Locale.ROOT);
        if (h.matches("[0-9.]+") || h.indexOf('.') < 0) return h;
        String[] p = h.split("\\.");
        int n = p.length;
        if (n >= 3 && p[n - 1].length() == 2 && p[n - 2].matches(
                "com|co|org|net|gov|edu|ac|gen|web|bel|k12|av|dr|tv|biz|info|name|tel|ltd|plc|nhs|or|ne|go")) {
            return p[n - 3] + "." + p[n - 2] + "." + p[n - 1];
        }
        return p[n - 2] + "." + p[n - 1];
    }

    // ------------------------------------------------------------------ requests

    private IHttpRequestResponse fetchStatic(String url, IHttpRequestResponse script) {
        try {
            URL u = new URL(url);
            if (!callbacks.isInScope(u)) return null;
            if (limiter != null && limiter.isHostBlocked(u.getHost())) return null;
            IHttpService svc = script != null ? script.getHttpService()
                    : helpers.buildHttpService(u.getHost(), port(u), u.getProtocol());
            byte[] req = burp.scan.RequestKit.minimalGet(helpers, hostHeader(u), u.getFile());
            if (req == null) return null;
            byte[] base = script != null ? script.getRequest() : req;
            if (!AgentRequestGuard.check(req, base, AgentRequestGuard.Tool.SEND_REQUEST, false).allowed) return null;
            return send(svc, req, u.getHost());
        } catch (Exception e) {
            return null;
        }
    }

    private void verify(IHttpRequestResponse seed, String host, List<Endpoint> picks, IHttpRequestResponse template,
                        Outcome out, StageListener l) {
        if (picks.isEmpty()) return;
        IHttpRequestResponse tpl = template != null ? template : seed;
        IHttpService svc = tpl.getHttpService();
        List<String> headers = templateHeaders(helpers.analyzeRequest(tpl).getHeaders());
        Map<String, int[]> calibration = new HashMap<>(); // first path segment → {status, length}
        for (Endpoint e : picks) {
            if (RunControl.stopped(l) || out.verifyRequests >= MAX_VERIFY) break;
            String seg = firstSegment(e.path);
            if (!calibration.containsKey(seg) && calibration.size() < 3) {
                String probe = (seg.isEmpty() ? "" : "/" + seg) + "/zq9" + Long.toHexString(System.nanoTime()) + "x";
                IHttpRequestResponse c = get(svc, headers, probe, tpl, host);
                out.verifyRequests++;
                calibration.put(seg, c == null || c.getResponse() == null ? null : statusAndLength(c.getResponse()));
                if (out.verifyRequests >= MAX_VERIFY) break;
            }
            IHttpRequestResponse rr = get(svc, headers, e.path, tpl, host);
            if (rr == null) continue;
            out.verifyRequests++;
            if (rr.getResponse() == null) continue;
            int[] sl = statusAndLength(rr.getResponse());
            int[] soft = calibration.get(seg);
            boolean exists = (sl[0] >= 200 && sl[0] < 300) || sl[0] == 401 || sl[0] == 403;
            boolean softHit = soft != null && soft[0] == sl[0] && similar(soft[1], sl[1]);
            if (!exists || softHit || burp.scan.Signals.looksLikeBlockPage(snippet(rr.getResponse()))) continue;
            callbacks.addToSiteMap(rr);
            out.verified.add(rr);
            if (l != null) l.siteLog(I18n.t("js.log.verified", e.path, sl[0]));
        }
    }

    private IHttpRequestResponse get(IHttpService svc, List<String> headers, String path, IHttpRequestResponse tpl,
                                     String host) {
        try {
            List<String> h = new ArrayList<>(headers);
            h.add(0, "GET " + path + " HTTP/1.1");
            byte[] req = helpers.buildHttpMessage(h, new byte[0]);
            AgentRequestGuard.Decision d = AgentRequestGuard.check(req, tpl.getRequest(),
                    AgentRequestGuard.Tool.SEND_REQUEST, false);
            if (!d.allowed || !d.readOnly) return null;
            URL u = AgentRequestGuard.urlOf(svc.getProtocol(), svc.getHost(), svc.getPort(), d.target);
            if (u == null || !callbacks.isInScope(u)) return null;
            if (limiter != null && limiter.isHostBlocked(host)) return null;
            return send(svc, req, host);
        } catch (Exception e) {
            return null;
        }
    }

    private IHttpRequestResponse send(IHttpService svc, byte[] req, String host) {
        if (limiter != null) limiter.acquire();
        long t0 = System.nanoTime();
        IHttpRequestResponse rr = callbacks.makeHttpRequest(svc, req);
        long ms = (System.nanoTime() - t0) / 1_000_000L;
        if (limiter != null) {
            int st = rr == null || rr.getResponse() == null ? 0 : helpers.analyzeResponse(rr.getResponse()).getStatusCode();
            limiter.noteResult(host, st, ms, rr == null || rr.getResponse() == null ? "" : snippet(rr.getResponse()));
        }
        return rr;
    }

    /** The template's headers minus the request line and anything tied to its body or cache state. */
    static List<String> templateHeaders(List<String> in) {
        List<String> out = new ArrayList<>();
        for (int i = 1; i < in.size(); i++) {
            String h = in.get(i);
            String l = h.toLowerCase(Locale.ROOT);
            if (l.startsWith("content-") || l.startsWith("if-") || l.startsWith("range:")
                    || l.startsWith("x-http-method") || l.startsWith("x-method-override")
                    || l.startsWith("x-original-url") || l.startsWith("x-rewrite-url")) continue;
            out.add(h);
        }
        return out;
    }

    // ------------------------------------------------------------------ findings

    private final Map<String, IHttpRequestResponse> messages = new HashMap<>();

    private void addMessageFor(String url, IHttpRequestResponse m) { messages.put(url, m); }

    private void buildFindings(URL seedUrl, String host, Map<String, IHttpRequestResponse> scripts, Outcome out) {
        String root = seedUrl.getProtocol() + "://" + seedUrl.getHost() + portSuffix(seedUrl);
        IHttpRequestResponse anyScript = scripts.isEmpty() ? null : scripts.values().iterator().next();

        // Secrets: one finding per kind + masked value (the same key in five chunks is one finding).
        for (JsAnalyzer.Secret s : out.inventory.secrets()) {
            String src = scriptUrlOf(s.source);
            Finding f = new Finding("Hardcoded Secret in Client-Side JavaScript", s.severity,
                    s.severity.equals("High") ? 0.9 : 0.6,
                    I18n.t("f.js.secret.desc", s.kind, s.name.isEmpty() ? "—" : s.name),
                    src,
                    I18n.t("f.js.secret.ev", s.kind, s.masked, s.source),
                    I18n.t("f.js.secret.exp"),
                    I18n.t("f.js.secret.rem"));
            // A named "secret" assignment is a lead, not proof: someone has to check the value is live.
            if (!s.severity.equals("High")) f.setNeedsReview(true);
            IHttpRequestResponse msg = scripts.get(src);
            if (msg == null) msg = messages.get(src);
            out.findings.add(f);
            out.findingMessages.add(msg != null ? msg : anyScript);
        }

        // Exposed source maps: one finding per host, listing them.
        if (!out.exposedMaps.isEmpty() || !out.inventory.inlineSourceMaps.isEmpty()) {
            StringBuilder ev = new StringBuilder();
            int shown = 0;
            for (String u : out.exposedMaps) { if (shown++ < 10) ev.append("\n• ").append(u); }
            for (String u : out.inventory.inlineSourceMaps) { if (shown++ < 10) ev.append("\n• ").append(u).append(" (inline)"); }
            Finding f = new Finding("Source Map Information Disclosure", "Low", 0.95,
                    I18n.t("f.js.srcmap.desc", out.exposedMaps.size() + out.inventory.inlineSourceMaps.size()),
                    root,
                    I18n.t("f.js.srcmap.ev") + ev,
                    I18n.t("f.js.srcmap.exp"),
                    I18n.t("f.js.srcmap.rem"));
            IHttpRequestResponse msg = out.exposedMaps.isEmpty() ? null : messages.get(out.exposedMaps.get(0));
            out.findings.add(f);
            out.findingMessages.add(msg != null ? msg : anyScript);
        }

        // Internal / non-production hosts named in production code.
        Set<String> internal = new LinkedHashSet<>();
        for (String h : out.inventory.internalHosts) if (!h.equals(host)) internal.add(h);
        if (!internal.isEmpty() && !JsAnalyzer.isInternalHost(host)) {
            StringBuilder ev = new StringBuilder();
            int shown = 0;
            for (String h : internal) { if (shown++ < 15) ev.append("\n• ").append(h); }
            Finding f = new Finding("Internal Host Information Disclosure", "Info", 0.8,
                    I18n.t("f.js.internal.desc", internal.size()),
                    root,
                    I18n.t("f.js.internal.ev") + ev,
                    I18n.t("f.js.internal.exp"),
                    I18n.t("f.js.internal.rem"));
            out.findings.add(f);
            out.findingMessages.add(anyScript);
        }
    }

    /** "https://x/a.js#inline-2" or "map!src/x.ts" → the script / page / map URL. */
    static String scriptUrlOf(String source) {
        if (source == null) return "";
        int bang = source.indexOf('!');
        String s = bang >= 0 ? source.substring(0, bang) : source;
        int hash = s.indexOf("#inline-");
        return hash >= 0 ? s.substring(0, hash) : s;
    }

    // ------------------------------------------------------------------ helpers

    private IHttpRequestResponse scriptFor(String mapUrl, Map<String, IHttpRequestResponse> scripts) {
        String guess = mapUrl.endsWith(".map") ? mapUrl.substring(0, mapUrl.length() - 4) : mapUrl;
        IHttpRequestResponse s = scripts.get(guess);
        if (s != null) return s;
        try {
            String mapHost = new URL(mapUrl).getHost();
            for (Map.Entry<String, IHttpRequestResponse> e : scripts.entrySet()) {
                if (new URL(e.getKey()).getHost().equalsIgnoreCase(mapHost)) return e.getValue();
            }
        } catch (Exception ignore) { }
        return null;
    }

    private static boolean hasSession(List<String> headers) {
        for (String h : headers) {
            String l = h.toLowerCase(Locale.ROOT);
            if (l.startsWith("cookie:") || l.startsWith("authorization:")) return true;
        }
        return false;
    }

    private String body(byte[] resp, IResponseInfo info) {
        try {
            int off = info.getBodyOffset();
            byte[] raw = Arrays.copyOfRange(resp, off, Math.min(resp.length, off + MAX_BODY_BYTES));
            String enc = header(info.getHeaders(), "content-encoding").toLowerCase(Locale.ROOT);
            if (enc.contains("br") || enc.contains("zstd")) return null; // no decoder without a new dependency
            if (enc.contains("gzip")) raw = readAll(new GZIPInputStream(new ByteArrayInputStream(raw)));
            else if (enc.contains("deflate")) raw = readAll(new InflaterInputStream(new ByteArrayInputStream(raw)));
            return new String(raw, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) >= 0) {
            bos.write(buf, 0, n);
            if (bos.size() > MAX_BODY_BYTES) break; // decompression bomb guard
        }
        return bos.toByteArray();
    }

    private static String header(List<String> headers, String name) {
        String p = name.toLowerCase(Locale.ROOT) + ":";
        for (String h : headers) {
            if (h.toLowerCase(Locale.ROOT).startsWith(p)) return h.substring(p.length()).trim();
        }
        return "";
    }

    private int[] statusAndLength(byte[] resp) {
        IResponseInfo ri = helpers.analyzeResponse(resp);
        return new int[]{ri.getStatusCode(), Math.max(0, resp.length - ri.getBodyOffset())};
    }

    private String snippet(byte[] resp) {
        try {
            int off = helpers.analyzeResponse(resp).getBodyOffset();
            return new String(resp, off, Math.min(4096, Math.max(0, resp.length - off)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    private static boolean similar(int a, int b) {
        int max = Math.max(a, b);
        return max == 0 || Math.abs(a - b) / (double) max < 0.05;
    }

    static String firstSegment(String path) {
        String p = stripQuery(path);
        int s = p.indexOf('/', 1);
        return s < 0 ? "" : p.substring(1, s);
    }

    static String stripQuery(String path) {
        int q = path.indexOf('?');
        return q >= 0 ? path.substring(0, q) : path;
    }

    private static String urlNoQuery(URL u) {
        return u.getProtocol() + "://" + u.getHost() + portSuffix(u) + (u.getPath() == null ? "/" : u.getPath());
    }

    private static String portSuffix(URL u) {
        int p = u.getPort();
        return p < 0 || p == u.getDefaultPort() ? "" : ":" + p;
    }

    private static int port(URL u) {
        return u.getPort() >= 0 ? u.getPort() : u.getDefaultPort();
    }

    private static String hostHeader(URL u) {
        return u.getHost() + portSuffix(u);
    }
}
