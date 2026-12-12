package burp.scan;

import burp.Finding;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IResponseInfo;
import burp.authz.OwnershipOracle;
import burp.engine.SharedRateLimiter;
import burp.report.ReproStep;

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * A REPRODUCIBILITY check on a finding that already passed the first gate: the finding's whole
 * {@link ReproStep reproduction bundle} — the caller's own request, the id-swap attack and the invalid-id
 * control — is sent again, live, and the same deterministic ownership test is applied to the fresh
 * responses.
 *
 * <p><b>What it does establish:</b> the result is stable. A finding produced by a transient response (a
 * cache artefact, a race, a one-off server hiccup, a session that changed underneath the scan) does not
 * reproduce and is flagged for review instead of being reported as confirmed.
 *
 * <p><b>What it does NOT establish:</b> it is not an independent judgment. It uses the same session and the
 * same oracle as the first pass, so a false positive caused by the data itself — two of the caller's own
 * objects, or data legitimately shared between accounts — reproduces just as faithfully. Telling those
 * apart needs a second account (the cross-owner tester), not a second sample.
 *
 * <p>Outcome: {@link Outcome#REPRODUCED} · {@link Outcome#NOT_REPRODUCED} (caller flags needs-review) ·
 * {@link Outcome#UNAVAILABLE} (no usable bundle, or the host is blocked — the first-pass result stands).
 *
 * @author Zahid Eroglu
 */
public class ReplayVerifier {

    public enum Outcome { REPRODUCED, NOT_REPRODUCED, UNAVAILABLE }

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;
    private final SharedRateLimiter limiter;
    private final PrintWriter stdout;
    private final PrintWriter stderr;

    public ReplayVerifier(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers,
                          SharedRateLimiter limiter, PrintWriter stdout, PrintWriter stderr) {
        this.callbacks = callbacks;
        this.helpers = helpers;
        this.limiter = limiter;
        this.stdout = stdout;
        this.stderr = stderr;
    }

    /** Read-only re-check: nothing but GET / HEAD / OPTIONS is sent again. */
    public Outcome verify(Finding f) {
        return verify(f, false);
    }

    /**
     * @param testEnvConsent whether the run this finding came from had the test-environment consent. The
     *                       re-check sends the recorded requests a second time, so it follows the same rule
     *                       as the probing that produced them ({@link MethodPolicy#idSwapAllowed}): reads
     *                       always, POST only with consent, PUT / PATCH / DELETE never — a bundle holding
     *                       any other request is not re-sent at all.
     */
    public Outcome verify(Finding f, boolean testEnvConsent) {
        try {
            if (f == null) return Outcome.UNAVAILABLE;
            List<ReproStep> steps = f.getReproSteps();
            if (steps == null || steps.isEmpty()) return Outcome.UNAVAILABLE;

            ReproStep own = find(steps, ReproStep.Role.OWN);
            ReproStep attack = find(steps, ReproStep.Role.ATTACK);
            ReproStep control = find(steps, ReproStep.Role.CONTROL);
            // The first pass requires a control and the caller's own object; a re-check without them would
            // be weaker than what it re-checks, so it is simply not run.
            if (attack == null || !attack.hasRequest()) return Outcome.UNAVAILABLE;
            if (control == null || !control.hasRequest()) return Outcome.UNAVAILABLE;
            if (own == null || !own.hasRequest()) return Outcome.UNAVAILABLE;

            for (ReproStep step : new ReproStep[]{own, attack, control}) {
                if (!MethodPolicy.idSwapAllowed(methodOf(step.getRequest()), testEnvConsent)) {
                    return Outcome.UNAVAILABLE;
                }
            }

            String host = attack.getHost();
            if (host == null || host.isEmpty()) return Outcome.UNAVAILABLE;
            if (limiter != null && limiter.isHostBlocked(host)) return Outcome.UNAVAILABLE;

            IHttpService svc = service(host, attack.getPort(), attack.isHttps());

            // All three are sampled again — including the caller's own object, so the comparison is between
            // three fresh responses rather than one fresh and two remembered ones.
            byte[] freshOwn = resend(svc, own.getRequest());
            byte[] freshAttack = resend(svc, attack.getRequest());
            byte[] freshControl = resend(svc, control.getRequest());
            if (freshOwn == null || freshAttack == null || freshControl == null) return Outcome.UNAVAILABLE;
            if (statusOf(freshOwn) != 200) return Outcome.UNAVAILABLE; // own object no longer readable → session changed

            // A 401/403/5xx on the replay is NOT a reproduced leak.
            int freshStatus = statusOf(freshAttack);
            if (freshStatus != 200) {
                note(f, "replay.notReproduced.status", freshStatus);
                return Outcome.NOT_REPRODUCED;
            }

            String ownBody = bodyText(freshOwn);
            String attackBody = bodyText(freshAttack);
            String controlBody = bodyText(freshControl);

            // Same test as the first pass: owner-identity tokens in the attack body that are in neither the
            // caller's own object nor the control. The id we injected is our own value, never evidence.
            Set<String> foreign = OwnershipOracle.foreignOwnerTokens(attackBody, ownBody, controlBody);
            String injected = injectedId(attack.getDetail());
            if (injected != null) foreign.remove(injected.toLowerCase(Locale.ROOT));

            if (!foreign.isEmpty()) {
                if (stdout != null) stdout.println("[ReplayVerifier] reproduced " + f.getType() + " @ " + host);
                return Outcome.REPRODUCED;
            }
            note(f, "replay.notReproduced.det");
            return Outcome.NOT_REPRODUCED;
        } catch (Exception e) {
            if (stderr != null) stderr.println("[ReplayVerifier] " + e.getMessage());
            return Outcome.UNAVAILABLE;
        }
    }

    // ---- helpers ------------------------------------------------------------------------------------

    private static ReproStep find(List<ReproStep> steps, ReproStep.Role role) {
        for (ReproStep s : steps) if (s.getRole() == role) return s;
        return null;
    }

    /** Method on the request line; "" when there is none (which no policy allows). */
    static String methodOf(byte[] request) {
        if (request == null) return "";
        int end = 0;
        while (end < request.length && end < 32 && request[end] != ' ' && request[end] != '\r' && request[end] != '\n') end++;
        if (end == 0 || end >= request.length || request[end] != ' ') return "";
        return new String(request, 0, end, StandardCharsets.ISO_8859_1);
    }

    private byte[] resend(IHttpService svc, byte[] request) {
        try {
            if (limiter != null) limiter.acquire();
            IHttpRequestResponse rr = callbacks.makeHttpRequest(svc, request);
            return rr == null ? null : rr.getResponse();
        } catch (Exception e) {
            return null;
        }
    }

    private int statusOf(byte[] resp) {
        try { return helpers.analyzeResponse(resp).getStatusCode(); }
        catch (Exception e) { return 0; }
    }

    private String bodyText(byte[] resp) {
        if (resp == null) return "";
        try {
            IResponseInfo ri = helpers.analyzeResponse(resp);
            int off = ri.getBodyOffset();
            if (off <= 0 || off > resp.length) return "";
            int end = Math.min(resp.length, off + 8192);
            return new String(resp, off, end - off, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    /** The value after the "→" in an attack-step detail ("param → 42") — the id WE injected, never evidence. */
    private String injectedId(String detail) {
        if (detail == null) return null;
        int arrow = detail.lastIndexOf('→');
        if (arrow < 0) return null;
        String v = detail.substring(arrow + 1).trim();
        return v.isEmpty() ? null : v;
    }

    private IHttpService service(String host, int port, boolean https) {
        final String h = host;
        final int p = port > 0 ? port : (https ? 443 : 80);
        final String proto = https ? "https" : "http";
        return new IHttpService() {
            public String getHost() { return h; }
            public int getPort() { return p; }
            public String getProtocol() { return proto; }
        };
    }

    private void note(Finding f, String key, Object... args) {
        try { f.addVerificationStep(burp.i18n.I18n.t(key, args)); } catch (Exception ignore) {}
    }
}
