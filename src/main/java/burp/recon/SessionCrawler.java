package burp.recon;

import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IResponseInfo;
import burp.MultiSessionTester;
import burp.authz.AccessOracle;
import burp.engine.AgentRequestGuard;
import burp.engine.SharedRateLimiter;

import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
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
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Authenticated, read-only walk of the target's pages, once per identity, so pages only a signed-in user (or only
 * an admin) is shown reach the site map before the later steps pick their targets.
 *
 * <p>Limits, all enforced here and not left to the target: GET only; the seed's scheme, host and port only;
 * links that end a session or look like an action (logout, delete, cancel, approve, transfer …) are never
 * requested; static files are skipped; at most {@link #MAX_PAGES} pages and {@link #MAX_SCRIPTS} scripts per
 * task, {@link #MAX_DEPTH} links deep, {@link #MAX_QUERY_VARIANTS} query variants per path. Only HTML is read
 * for links (a linear scan, no regex over the whole page). In Burp every request also passes Burp's scope, the
 * shared rate limiter and WAF breaker, and {@link AgentRequestGuard} (same host, read-only).
 *
 * @author Zahid Eroglu
 */
public final class SessionCrawler {

    public static final int MAX_PAGES = 60;
    public static final int MAX_SCRIPTS = 20;
    public static final int MAX_DEPTH = 3;
    static final int MAX_IDENTITIES = 3;
    static final int MAX_QUERY_VARIANTS = 3;
    static final int MAX_PARSE_CHARS = 2 * 1024 * 1024;
    static final int MAX_TAG_CHARS = 4096;
    static final int MAX_LINKS_PER_PAGE = 300;
    /** Requests in a row that could not be sent (scope, guard, WAF breaker): the rest would not be sent either. */
    static final int MAX_CONSECUTIVE_UNSENT = 5;

    /** One GET as one identity. Null when the request was not sent. */
    public interface Fetcher {
        Page get(URL url, int identity);
    }

    public static final class Page {
        public final int status;
        public final String contentType;
        public final String body;
        public final String location;

        public Page(int status, String contentType, String body, String location) {
            this.status = status;
            this.contentType = contentType == null ? "" : contentType;
            this.body = body == null ? "" : body;
            this.location = location;
        }
    }

    public static final class Outcome {
        public int identities;
        public int requests;
        public int pages;
        public int scripts;
        public int skippedRisky;
        public boolean stopped;
        /** Every URL that answered 2xx/401/403 (what the site map gained). */
        public final Set<String> found = new LinkedHashSet<>();
        /** Other hosts of the same site its pages link to, each with one address; never requested here. */
        public final Map<String, String> related = new LinkedHashMap<>();
    }

    static final class Link {
        final URL url;
        final boolean script;

        Link(URL url, boolean script) {
            this.url = url;
            this.script = script;
        }
    }

    private static final class Item {
        final URL url;
        final int depth;

        Item(URL url, int depth) {
            this.url = url;
            this.depth = depth;
        }
    }

    private SessionCrawler() {}

    // ------------------------------------------------------------------ walk

    public static Outcome crawl(URL seed, List<URL> starts, int identities, Fetcher fetcher, BooleanSupplier stop) {
        Outcome out = new Outcome();
        if (seed == null || fetcher == null) return out;
        int who = Math.max(1, Math.min(identities, MAX_IDENTITIES));
        out.identities = who;
        int perIdentity = Math.max(1, MAX_PAGES / who);
        Set<String> scriptsSeen = new HashSet<>();
        Set<String> riskySeen = new HashSet<>();
        int[] unsent = {0};

        for (int id = 0; id < who; id++) {
            Set<String> visited = new HashSet<>();
            Map<String, Integer> variants = new HashMap<>();
            ArrayDeque<Item> queue = new ArrayDeque<>();
            if (starts != null) {
                for (URL s : starts) offer(seed, s, 0, visited, variants, riskySeen, out, queue);
            }
            int pages = 0;
            while (!queue.isEmpty() && pages < perIdentity) {
                if (stopped(stop)) {
                    out.stopped = true;
                    return out;
                }
                Item it = queue.poll();
                Page p = fetcher.get(it.url, id);
                if (!sent(p, unsent)) {
                    if (unsent[0] >= MAX_CONSECUTIVE_UNSENT) return out;
                    continue;
                }
                pages++;
                out.requests++;
                if (useful(p.status)) {
                    out.pages++;
                    out.found.add(it.url.toString());
                }
                if (it.depth >= MAX_DEPTH) continue;
                if (p.status >= 300 && p.status < 400 && p.location != null) {
                    offer(seed, resolve(it.url, p.location), it.depth + 1, visited, variants, riskySeen, out, queue);
                }
                if (!isHtml(p)) continue;
                for (Link k : extractLinks(p.body, it.url)) {
                    noteRelated(seed, k, out.related);
                    if (!k.script) {
                        offer(seed, k.url, it.depth + 1, visited, variants, riskySeen, out, queue);
                        continue;
                    }
                    if (out.scripts >= MAX_SCRIPTS || !sameOrigin(seed, k.url) || isRisky(k.url)) continue;
                    if (!scriptsSeen.add(key(k.url))) continue;
                    if (stopped(stop)) {
                        out.stopped = true;
                        return out;
                    }
                    Page js = fetcher.get(k.url, id);
                    if (!sent(js, unsent)) {
                        if (unsent[0] >= MAX_CONSECUTIVE_UNSENT) return out;
                        continue;
                    }
                    out.requests++;
                    out.scripts++;
                    if (useful(js.status)) out.found.add(k.url.toString());
                }
            }
        }
        return out;
    }

    private static boolean stopped(BooleanSupplier stop) {
        return stop != null && stop.getAsBoolean();
    }

    private static boolean sent(Page p, int[] unsent) {
        if (p == null) {
            unsent[0]++;
            return false;
        }
        unsent[0] = 0;
        return true;
    }

    private static void offer(URL seed, URL u, int depth, Set<String> visited, Map<String, Integer> variants,
                              Set<String> riskySeen, Outcome out, ArrayDeque<Item> queue) {
        if (u == null || !sameOrigin(seed, u) || isStatic(u)) return;
        if (isRisky(u)) {
            if (riskySeen.add(key(u))) out.skippedRisky++;
            return;
        }
        String k = key(u);
        if (visited.contains(k)) return;
        String path = u.getPath() == null || u.getPath().isEmpty() ? "/" : u.getPath();
        if (u.getQuery() != null) {
            int n = variants.containsKey(path) ? variants.get(path) : 0;
            if (n >= MAX_QUERY_VARIANTS) return;
            variants.put(path, n + 1);
        }
        visited.add(k);
        queue.add(new Item(u, depth));
    }

    static boolean useful(int status) {
        return (status >= 200 && status < 300) || status == 401 || status == 403;
    }

    static boolean isHtml(Page p) {
        String ct = p.contentType.toLowerCase(Locale.ROOT);
        if (ct.contains("html")) return true;
        if (!ct.isEmpty()) return false;
        String b = p.body;
        int i = 0;
        while (i < b.length() && i < 256 && Character.isWhitespace(b.charAt(i))) i++;
        return i < b.length() && b.charAt(i) == '<';
    }

    // ------------------------------------------------------------------ other hosts of the same site

    private static final int MAX_RELATED = 8;
    /** Second levels under a country code where strangers register names ("com.tr", "co.uk"). */
    private static final Set<String> SHARED = new HashSet<>(Arrays.asList("com", "co", "org", "or", "net", "gov", "gob", "edu", "ac",
            "gen", "web", "bel", "pol", "k12", "av", "dr", "info", "biz", "name", "tv", "ne", "go", "mil"));

    /** Two different hosts of one site: one is below the other, or both are below the same registered name. */
    public static boolean sameSite(String a, String b) {
        if (a == null || b == null || a.isEmpty() || b.isEmpty() || a.equalsIgnoreCase(b)) return false;
        String x = siteOf(a), y = siteOf(b);
        return x != null && x.equals(y);
    }

    /** "example.com" of "app.example.com"; null for an address or a single name. */
    private static String siteOf(String host) {
        String[] l = host.toLowerCase(Locale.ROOT).split("\\.");
        int n = l.length;
        if (n < 2 || l[n - 1].isEmpty() || Character.isDigit(l[n - 1].charAt(0))) return null;
        int take = n > 2 && l[n - 1].length() == 2 && SHARED.contains(l[n - 2]) ? 3 : 2;
        return String.join(".", Arrays.copyOfRange(l, n - take, n));
    }

    /** The same site's other hosts a page links to, each with one address. */
    public static Map<String, String> relatedHosts(String html, URL page) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Link k : extractLinks(html, page)) noteRelated(page, k, out);
        return out;
    }

    private static void noteRelated(URL page, Link k, Map<String, String> into) {
        if (k.script || k.url == null || !sameSite(page.getHost(), k.url.getHost()) || isStatic(k.url) || isRisky(k.url)) return;
        String host = k.url.getHost().toLowerCase(Locale.ROOT);
        String path = k.url.getPath() == null ? "" : k.url.getPath().toLowerCase(Locale.ROOT);
        boolean entrance = path.contains("login") || path.contains("signin") || path.contains("giris");
        // Without the query: it can carry a token. A sign-in page says most about what the host is.
        if (into.containsKey(host) ? entrance : into.size() < MAX_RELATED) {
            into.put(host, k.url.getProtocol() + "://" + k.url.getAuthority() + (k.url.getPath() == null ? "/" : k.url.getPath()));
        }
    }

    // ------------------------------------------------------------------ URL rules

    /** Scheme + host + port + path + query, without the fragment. */
    static String key(URL u) {
        String path = u.getPath() == null || u.getPath().isEmpty() ? "/" : u.getPath();
        return u.getProtocol().toLowerCase(Locale.ROOT) + "://" + u.getHost().toLowerCase(Locale.ROOT) + ":"
                + effectivePort(u) + path + (u.getQuery() == null ? "" : "?" + u.getQuery());
    }

    static int effectivePort(URL u) {
        return u.getPort() != -1 ? u.getPort() : u.getDefaultPort();
    }

    static boolean sameOrigin(URL seed, URL u) {
        if (seed == null || u == null) return false;
        String p = u.getProtocol() == null ? "" : u.getProtocol().toLowerCase(Locale.ROOT);
        if (!"http".equals(p) && !"https".equals(p)) return false;
        return p.equalsIgnoreCase(seed.getProtocol())
                && u.getHost() != null && u.getHost().equalsIgnoreCase(seed.getHost())
                && effectivePort(u) == effectivePort(seed);
    }

    private static final Set<String> STATIC_EXT = new HashSet<>(Arrays.asList(
            "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif", "woff", "woff2", "ttf", "otf",
            "eot", "mp4", "mp3", "webm", "avi", "mov", "wav", "ogg", "pdf", "zip", "gz", "tgz", "rar", "7z", "exe",
            "dmg", "apk", "msi", "iso", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "map"));

    static boolean isStatic(URL u) { return isStaticPath(u.getPath()); }

    /** An image, font, style sheet, video or download by its name; scripts are not. */
    public static boolean isStaticPath(String p) {
        String path = p == null ? "" : p.toLowerCase(Locale.ROOT);
        int slash = path.lastIndexOf('/');
        int dot = path.lastIndexOf('.');
        return dot > slash && STATIC_EXT.contains(path.substring(dot + 1));
    }

    /** Words that are an action wherever they appear in the path or query. */
    private static final String[] RISKY_PARTS = {
            "logout", "log-out", "log_out", "logoff", "signout", "sign-out", "sign_out", "delete", "remove",
            "destroy", "unsubscribe", "deactivate", "revoke", "terminate", "purge", "truncate", "cikis", "çıkış"};
    /** Short words that are an action only as a whole word ("sil", not "silver"). */
    private static final Set<String> RISKY_WORDS = new HashSet<>(Arrays.asList(
            "exit", "cancel", "reset", "drop", "disable", "close", "approve", "confirm", "execute", "pay", "send",
            "transfer", "submit", "sil", "iptal", "kapat", "onayla", "gonder", "gönder", "ode", "öde"));
    private static final Pattern WORD_SPLIT = Pattern.compile("[^\\p{L}\\p{N}]+");

    /** Never requested: links that end the session or look like an action, even though they are GETs. */
    static boolean isRisky(URL u) {
        String path = u.getPath() == null ? "" : u.getPath();
        String raw = path + (u.getQuery() == null ? "" : "?" + u.getQuery());
        String s = decode(raw).toLowerCase(Locale.ROOT);
        if (AccessOracle.endsSession(decode(path))) return true;
        for (String part : RISKY_PARTS) if (s.contains(part)) return true;
        for (String w : WORD_SPLIT.split(s)) if (RISKY_WORDS.contains(w)) return true;
        return false;
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s.replace("+", "%2B"), "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    static URL resolve(URL base, String ref) {
        if (ref == null) return null;
        String r = ref.trim().replace("&amp;", "&").replace("&#38;", "&");
        if (r.isEmpty() || r.startsWith("#")) return null;
        String lower = r.toLowerCase(Locale.ROOT);
        int colon = lower.indexOf(':');
        int slash = lower.indexOf('/');
        if (colon > 0 && (slash < 0 || colon < slash)
                && !lower.startsWith("http:") && !lower.startsWith("https:")) {
            return null; // javascript:, data:, mailto:, tel:, vbscript: …
        }
        try {
            URL u = new URL(base, r);
            String file = (u.getPath() == null || u.getPath().isEmpty() ? "/" : u.getPath())
                    + (u.getQuery() == null ? "" : "?" + u.getQuery());
            return new URL(u.getProtocol(), u.getHost(), u.getPort(), file);
        } catch (Exception e) {
            return null;
        }
    }

    // ------------------------------------------------------------------ HTML

    private static final Pattern ATTR = Pattern.compile(
            "(?:^|\\s)(href|src|action|method)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'>]+))",
            Pattern.CASE_INSENSITIVE);

    /**
     * Links of an HTML page: {@code a/area href}, {@code iframe/frame src}, GET-form {@code action}, and
     * {@code script src} (marked as script). One pass over the text; a tag longer than {@link #MAX_TAG_CHARS}
     * is skipped, so a hostile page cannot make this slow.
     */
    static List<Link> extractLinks(String html, URL base) {
        List<Link> out = new ArrayList<>();
        if (html == null) return out;
        int n = Math.min(html.length(), MAX_PARSE_CHARS);
        int i = 0;
        while (i < n && out.size() < MAX_LINKS_PER_PAGE) {
            int lt = html.indexOf('<', i);
            if (lt < 0 || lt >= n) break;
            int j = lt + 1;
            int gt = -1;
            while (j < n && j - lt <= MAX_TAG_CHARS) {
                char c = html.charAt(j);
                if (c == '>') {
                    gt = j;
                    break;
                }
                if (c == '<') break; // a new tag starts here; the outer loop picks it up
                j++;
            }
            if (gt < 0) {
                i = j > lt ? j : lt + 1;
                continue;
            }
            Link k = linkOf(html.substring(lt + 1, gt), base);
            if (k != null) out.add(k);
            i = gt + 1;
        }
        return out;
    }

    private static Link linkOf(String tag, URL base) {
        int e = 0;
        while (e < tag.length() && Character.isLetter(tag.charAt(e))) e++;
        if (e == 0) return null;
        String name = tag.substring(0, e).toLowerCase(Locale.ROOT);
        String attrs = tag.substring(e);
        Map<String, String> a = new HashMap<>();
        Matcher m = ATTR.matcher(attrs);
        while (m.find()) {
            String k = m.group(1).toLowerCase(Locale.ROOT);
            if (a.containsKey(k)) continue;
            String v = m.group(2) != null ? m.group(2) : m.group(3) != null ? m.group(3) : m.group(4);
            a.put(k, v);
        }
        String ref;
        boolean script = false;
        switch (name) {
            case "a":
            case "area":
                ref = a.get("href");
                break;
            case "iframe":
            case "frame":
                ref = a.get("src");
                break;
            case "script":
                ref = a.get("src");
                script = true;
                break;
            case "form":
                String method = a.get("method");
                if (method != null && !"get".equalsIgnoreCase(method.trim())) return null;
                ref = a.get("action"); // the form's address only; no field is ever filled in or sent
                break;
            default:
                return null;
        }
        URL u = resolve(base, ref);
        return u == null ? null : new Link(u, script);
    }

    // ------------------------------------------------------------------ Burp

    /**
     * The crawl over Burp: one identity per session in {@code roles} (none → the seed's own headers), the seed's
     * other headers kept. A request is sent only if it is in Burp's scope, the host is not blocked by the WAF
     * breaker, and {@link AgentRequestGuard} allows it as a read-only GET to the seed's host.
     */
    public static Outcome runInBurp(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers,
                                    SharedRateLimiter limiter, MultiSessionTester sessions,
                                    IHttpRequestResponse seed, List<MultiSessionTester.UserSession> roles,
                                    BooleanSupplier stop) {
        URL seedUrl;
        List<String> headers;
        try {
            seedUrl = helpers.analyzeRequest(seed).getUrl();
            headers = JsSurfaceScanner.templateHeaders(helpers.analyzeRequest(seed).getHeaders());
        } catch (Exception e) {
            return new Outcome();
        }
        List<MultiSessionTester.UserSession> who = roles == null ? new ArrayList<MultiSessionTester.UserSession>()
                : new ArrayList<>(roles);
        List<URL> starts = new ArrayList<>();
        URL root = resolve(seedUrl, "/");
        if (root != null) starts.add(root);
        URL self = resolve(seedUrl, seedUrl.getFile());
        if (self != null) starts.add(self);
        IHttpService svc = seed.getHttpService();
        byte[] base = seed.getRequest();
        Fetcher f = (url, id) -> fetch(callbacks, helpers, limiter, sessions, svc, base, headers,
                who.isEmpty() ? null : who.get(id), url);
        return crawl(seedUrl, starts, who.isEmpty() ? 1 : who.size(), f, stop);
    }

    private static Page fetch(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers, SharedRateLimiter limiter,
                              MultiSessionTester sessions, IHttpService svc, byte[] base, List<String> headers,
                              MultiSessionTester.UserSession as, URL url) {
        try {
            if (!callbacks.isInScope(url)) return null;
            if (limiter != null && limiter.isHostBlocked(url.getHost())) return null;
            List<String> h = new ArrayList<>(headers);
            String file = url.getFile() == null || url.getFile().isEmpty() ? "/" : url.getFile();
            h.add(0, "GET " + file + " HTTP/1.1");
            byte[] req = helpers.buildHttpMessage(h, new byte[0]);
            if (as != null && sessions != null) req = sessions.applySession(req, as, svc.getHost());
            AgentRequestGuard.Decision d = AgentRequestGuard.check(req, base, AgentRequestGuard.Tool.SEND_REQUEST, false);
            if (!d.allowed || !d.readOnly || !"GET".equalsIgnoreCase(d.method)) return null;

            if (limiter != null) limiter.acquire();
            long t0 = System.nanoTime();
            IHttpRequestResponse rr = callbacks.makeHttpRequest(svc, req);
            long ms = (System.nanoTime() - t0) / 1_000_000L;
            byte[] resp = rr == null ? null : rr.getResponse();
            IResponseInfo ri = resp == null ? null : helpers.analyzeResponse(resp);
            int status = ri == null ? 0 : ri.getStatusCode();
            int off = ri == null ? 0 : Math.min(ri.getBodyOffset(), resp.length);
            String head = resp == null ? "" : new String(resp, off, Math.min(2048, resp.length - off), StandardCharsets.UTF_8);
            if (limiter != null) limiter.noteResult(url.getHost(), status, ms, head);
            if (ri == null) return new Page(0, "", "", null);

            String ct = "";
            String loc = null;
            for (String hd : ri.getHeaders()) {
                String l = hd.toLowerCase(Locale.ROOT);
                if (l.startsWith("content-type:")) ct = hd.substring(13).trim();
                else if (l.startsWith("location:")) loc = hd.substring(9).trim();
            }
            if (useful(status) && !burp.scan.Signals.looksLikeBlockPage(head)) callbacks.addToSiteMap(rr);
            String body = new String(resp, off, Math.min(MAX_PARSE_CHARS, resp.length - off), StandardCharsets.UTF_8);
            return new Page(status, ct, body, loc);
        } catch (Exception e) {
            return null;
        }
    }
}
