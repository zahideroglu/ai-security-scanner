package burp.recon;

import burp.Finding;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IRequestInfo;
import burp.authz.OwnershipOracle;
import burp.engine.DetectionStage;
import burp.engine.SharedRateLimiter;
import burp.engine.StageListener;
import burp.i18n.I18n;
import burp.scan.KnownExploited;
import burp.scan.RequestKit;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Host-level fingerprint for exposed AI-application frameworks (Langflow, Flowise, LangServe, an open
 * Ollama server) — an attack surface Burp's signature scanner does not fingerprint.
 *
 * <p><b>Strictly safe.</b> Only plain identification GETs are sent; a known-sensitive endpoint is requested
 * with a bare GET to learn whether it answers, never with an exploit payload.
 *
 * <p><b>It reports what it observed, no more.</b>
 * <ul>
 *   <li>A catch-all host (a single-page app that answers 200 with the same shell for every path) is
 *       calibrated first with a path that cannot exist; a "signature" that merely equals that shell does
 *       not count.</li>
 *   <li>A signature is a set of markers that must ALL be present on a framework-specific path, not one word
 *       anywhere — a blog post that mentions "LangServe" is not LangServe.</li>
 *   <li>The installed version is read when the framework publishes it, and a known vulnerability is stated
 *       as applicable ONLY when that version is in the affected range. With no version, the report says the
 *       vulnerability was not verified.</li>
 *   <li>A bare GET cannot tell whether a POST-only endpoint is protected: the 405 it gets is produced
 *       before any authentication runs. So 405 means "the route exists", nothing about access.</li>
 *   <li>Severity follows the evidence: High for a version confirmed affected by a KEV-listed vulnerability or
 *       a sensitive endpoint that answers 200 without credentials; otherwise Medium or Low.</li>
 * </ul>
 *
 * @author Zahid Eroglu
 */
public class AiFrameworkProbe {

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;
    private final PrintWriter stdout;

    public AiFrameworkProbe(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers, PrintWriter stdout) {
        this.callbacks = callbacks;
        this.helpers = helpers;
        this.stdout = stdout;
    }

    /** One way to recognise a framework: a path whose (lower-cased) body contains ALL the markers. */
    static final class Sig {
        final String path;
        final String[] all;
        Sig(String path, String... all) { this.path = path; this.all = all; }
    }

    /** A known vulnerability and the versions it affects. Exactly one of the two bounds is set. */
    static final class Vuln {
        final String cve, what;
        final String fixedIn;          // affected: version <  fixedIn
        final String affectedThrough;  // affected: version <= affectedThrough
        Vuln(String cve, String what, String fixedIn, String affectedThrough) {
            this.cve = cve; this.what = what; this.fixedIn = fixedIn; this.affectedThrough = affectedThrough;
        }
        boolean affects(String version) {
            if (version == null) return false;
            return fixedIn != null ? compareVersions(version, fixedIn) < 0
                                   : compareVersions(version, affectedThrough) <= 0;
        }
        String range() { return fixedIn != null ? "< " + fixedIn : "<= " + affectedThrough; }
    }

    static final class Fw {
        final String name;
        final Sig[] signatures;      // any ONE signature identifies the framework
        final String versionPath;    // returns JSON with a "version" member, or null
        final String[] sensitivePaths;
        final Vuln[] vulns;
        Fw(String name, Sig[] signatures, String versionPath, String[] sensitivePaths, Vuln[] vulns) {
            this.name = name; this.signatures = signatures; this.versionPath = versionPath;
            this.sensitivePaths = sensitivePaths; this.vulns = vulns;
        }
    }

    // Affected ranges are the ones stated in each CVE's NVD description (checked 2026-11-21).
    static final Fw[] FRAMEWORKS = {
            new Fw("Langflow",
                    new Sig[]{new Sig("/api/v1/version", "\"version\"", "langflow")},
                    "/api/v1/version",
                    new String[]{"/api/v1/validate/code"},
                    new Vuln[]{
                            new Vuln("CVE-2025-3248", "unauthenticated code execution via /api/v1/validate/code", "1.3.0", null),
                            new Vuln("CVE-2026-33497", "path traversal in the profile-picture download", "1.7.1", null)}),
            new Fw("Flowise",
                    new Sig[]{new Sig("/", "<title>flowise")},
                    "/api/v1/version",
                    new String[]{"/api/v1/openai-assistants-file"},
                    new Vuln[]{
                            new Vuln("CVE-2024-36420", "arbitrary file read via /api/v1/openai-assistants-file", null, "1.4.3")}),
            new Fw("LangServe",
                    new Sig[]{new Sig("/openapi.json", "/invoke", "/batch", "/stream_log")},
                    null,
                    new String[]{"/playground/"},
                    new Vuln[0]),
            new Fw("Ollama",
                    new Sig[]{new Sig("/", "ollama is running"),
                              new Sig("/api/tags", "\"models\"", "\"digest\"", "\"modified_at\"")},
                    "/api/version",
                    new String[]{"/api/tags"},
                    new Vuln[0]),
    };

    /** What a bare GET of a sensitive endpoint showed. Ordered weakest → strongest exposure. */
    enum Reach { NONE, GATED, EXISTS, HANDLER, OPEN }

    static Reach classify(int status, boolean equalsCatchAll) {
        if (status == 200) return equalsCatchAll ? Reach.NONE : Reach.OPEN;   // answered without credentials
        if (status == 401 || status == 403) return Reach.GATED;               // asks for credentials
        if (status == 405) return Reach.EXISTS;                               // route exists; says nothing about auth
        if (status == 400 || status == 422 || status == 500) return Reach.HANDLER; // reached validation/handler unchallenged
        return Reach.NONE;
    }

    /**
     * Severity from what was actually established.
     * @param kevAffected       the installed version is in the affected range of a KEV-listed vulnerability
     * @param otherAffected     the installed version is in the affected range of another known vulnerability
     */
    static String severityFor(boolean kevAffected, boolean otherAffected, Reach reach) {
        if (kevAffected || reach == Reach.OPEN) return "High";
        if (otherAffected || reach == Reach.HANDLER) return "Medium";
        return "Low";
    }

    /** Numeric dotted-version compare ("1.10.0" > "1.9.3"); non-numeric suffixes are ignored. */
    static int compareVersions(String a, String b) {
        String[] pa = a.split("\\."), pb = b.split("\\.");
        for (int i = 0; i < Math.max(pa.length, pb.length); i++) {
            int x = i < pa.length ? leadingInt(pa[i]) : 0;
            int y = i < pb.length ? leadingInt(pb[i]) : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    private static int leadingInt(String s) {
        int n = 0, i = 0;
        while (i < s.length() && Character.isDigit(s.charAt(i))) { n = n * 10 + (s.charAt(i) - '0'); i++; }
        return n;
    }

    private static final Pattern VERSION = Pattern.compile("\"version\"\\s*:\\s*\"v?(\\d+(?:\\.\\d+){1,3})");

    /** The value of a JSON "version" member in a (lower-cased) body, or null. */
    static String parseVersion(String bodyLower) {
        if (bodyLower == null) return null;
        Matcher m = VERSION.matcher(bodyLower);
        return m.find() ? m.group(1) : null;
    }

    static boolean matches(Sig sig, String bodyLower) {
        if (bodyLower == null || bodyLower.isEmpty()) return false;
        for (String marker : sig.all) {
            if (!bodyLower.contains(marker.toLowerCase(Locale.ROOT))) return false;
        }
        return true;
    }

    /**
     * Fingerprint the seed's host. Returns one Finding per detected framework (empty if none).
     * Never throws into the caller.
     */
    public List<Finding> probe(IHttpRequestResponse seed, SharedRateLimiter limiter, StageListener l) {
        List<Finding> out = new ArrayList<>();
        try {
            IRequestInfo ri = helpers.analyzeRequest(seed);
            String host = ri.getUrl().getHost();
            IHttpService svc = seed.getHttpService();
            if (host == null || svc == null) return out;
            String root = ri.getUrl().getProtocol() + "://" + host
                    + (ri.getUrl().getPort() > 0 && ri.getUrl().getPort() != ri.getUrl().getDefaultPort()
                        ? ":" + ri.getUrl().getPort() : "");

            // Calibrate: what does this host answer for a path that cannot exist?
            Resp catchAll = get(svc, host, "/appsechunter-" + Long.toHexString(System.nanoTime()) + "-none", limiter);
            String shell = (catchAll != null && catchAll.status == 200) ? catchAll.bodyLower : null;

            java.util.Map<String, Resp> cache = new java.util.HashMap<>(); // each path is fetched once

            for (Fw fw : FRAMEWORKS) {
                Sig hit = null;
                Resp hitResp = null;
                for (Sig sig : fw.signatures) {
                    Resp r = cached(cache, svc, host, sig.path, limiter);
                    if (r == null || r.status != 200) continue;
                    if (shell != null && OwnershipOracle.bodiesEquivalent(r.bodyLower, shell)) continue; // just the shell
                    if (matches(sig, r.bodyLower)) { hit = sig; hitResp = r; break; }
                }
                if (hit == null) continue; // not this framework

                if (l != null) l.onStageProgress(DetectionStage.RECON,
                        "⚠ AI uygulama çatısı tespit edildi: " + fw.name + " (" + host + ")");

                // Installed version, when the framework publishes one.
                String version = null;
                if (fw.versionPath != null) {
                    Resp vr = cached(cache, svc, host, fw.versionPath, limiter);
                    if (vr != null && vr.status == 200) version = parseVersion(vr.bodyLower);
                }

                // Sensitive endpoint(s): a bare GET, strongest observation wins.
                Reach reach = Reach.NONE;
                String reachDetail = "";
                for (String sp : fw.sensitivePaths) {
                    Resp r = cached(cache, svc, host, sp, limiter);
                    if (r == null) continue;
                    boolean isShell = shell != null && OwnershipOracle.bodiesEquivalent(r.bodyLower, shell);
                    Reach c = classify(r.status, isShell);
                    if (c.ordinal() > reach.ordinal()) { reach = c; reachDetail = sp + " → HTTP " + r.status; }
                }

                // Known vulnerabilities: applicable only when the version is in range.
                boolean kevAffected = false, otherAffected = false;
                StringBuilder vulnText = new StringBuilder();
                for (Vuln v : fw.vulns) {
                    if (version == null) {
                        vulnText.append("\n• ").append(I18n.t("f.aiapp.vuln.unverified", v.cve, v.what, v.range()));
                    } else if (v.affects(version)) {
                        vulnText.append("\n• ").append(I18n.t("f.aiapp.vuln.affected", v.cve, v.what, v.range(), version));
                        if (KnownExploited.isKev(v.cve)) {
                            kevAffected = true;
                            vulnText.append(" ").append(I18n.t("f.kev.note", v.cve, KnownExploited.kevDateAdded(v.cve)));
                        } else {
                            otherAffected = true;
                        }
                    } else {
                        vulnText.append("\n• ").append(I18n.t("f.aiapp.vuln.notaffected", v.cve, v.range(), version));
                    }
                }

                String severity = severityFor(kevAffected, otherAffected, reach);
                double confidence = 0.85; // a full multi-marker signature on a framework-specific path

                String evidence = I18n.t("f.aiapp.ev", hit.path, hitResp.status, String.join(" + ", hit.all),
                        reach == Reach.NONE ? "—" : reachDetail)
                        + "\n" + (version != null ? I18n.t("f.aiapp.version.known", version)
                                                  : I18n.t("f.aiapp.version.unknown"));
                String exploitation = I18n.t("f.aiapp.reach." + reach.name().toLowerCase(Locale.ROOT))
                        + (vulnText.length() > 0 ? "\n" + I18n.t("f.aiapp.vuln.header") + vulnText : "")
                        + "\n" + I18n.t("f.aiapp.exp");

                Finding f = new Finding(
                        "AI Application Framework Exposure",
                        severity,
                        confidence,
                        I18n.t("f.aiapp.desc", fw.name, root),
                        root,
                        evidence,
                        exploitation,
                        I18n.t("f.aiapp.rem", fw.name));
                out.add(f);
                if (stdout != null) stdout.println("[AiFrameworkProbe] " + fw.name + " @ " + host
                        + " version=" + (version == null ? "?" : version) + " reach=" + reach + " sev=" + severity);
            }
        } catch (Exception ignore) {
        }
        return out;
    }

    private static final class Resp {
        final int status; final String bodyLower;
        Resp(int status, String bodyLower) { this.status = status; this.bodyLower = bodyLower; }
    }

    private Resp cached(java.util.Map<String, Resp> cache, IHttpService svc, String host, String path,
                        SharedRateLimiter limiter) {
        if (cache.containsKey(path)) return cache.get(path);
        Resp r = get(svc, host, path, limiter);
        cache.put(path, r);
        return r;
    }

    private Resp get(IHttpService svc, String host, String path, SharedRateLimiter limiter) {
        try {
            if (limiter != null) {
                if (limiter.isHostBlocked(host)) return null; // never probe into a tripped host
                limiter.acquire();
            }
            byte[] req = RequestKit.minimalGet(helpers, host, path);
            if (req == null) return null;
            IHttpRequestResponse rr = callbacks.makeHttpRequest(svc, req);
            byte[] resp = rr == null ? null : rr.getResponse();
            if (resp == null) return new Resp(0, "");
            int sc = helpers.analyzeResponse(resp).getStatusCode();
            int bodyOff = helpers.analyzeResponse(resp).getBodyOffset();
            String body = "";
            if (bodyOff > 0 && bodyOff <= resp.length) {
                int end = Math.min(resp.length, bodyOff + 8192); // cap: markers appear early
                body = new String(resp, bodyOff, end - bodyOff, java.nio.charset.StandardCharsets.UTF_8);
            }
            return new Resp(sc, body.toLowerCase(Locale.ROOT));
        } catch (Exception e) {
            return null;
        }
    }
}
