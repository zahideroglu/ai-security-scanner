package burp.authz;

import burp.IExtensionHelpers;
import burp.IResponseInfo;
import burp.i18n.I18n;
import burp.scan.Signals;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Deterministic access-control policy: classifies a response as GRANTED / DENIED,
 * ranks roles by trust, recognises privileged/protected paths, and turns a filled
 * {@link AuthMatrix} into a list of {@link AuthMatrix.Violation}s (no AI).
 *
 * @author Zahid Eroglu
 */
public class AccessOracle {

    private final IExtensionHelpers helpers;

    public AccessOracle(IExtensionHelpers helpers) { this.helpers = helpers; }

    /** Explicit "this is the sign-in screen" markers. */
    private static final Pattern LOGIN_MARKER = Pattern.compile(
            "(<umb-auth|\"loginurl\"|>\\s*sign in|>\\s*log in|oturum aç|giriş yap)", Pattern.CASE_INSENSITIVE);

    private static final Pattern PASSWORD_INPUT = Pattern.compile(
            "type=[\"']password[\"']", Pattern.CASE_INSENSITIVE);

    /**
     * Session-DEAD signals: a 200 body that says the session died (e.g. a gateway that answers 200 with
     * "Oturumunuz sonlanmıştır"). Without these a dead body-carried session reads as GRANTED and the scanner
     * keeps testing on it.
     *
     * <p>Written to match a STATEMENT, not a field name: the words must be separated ("session expired",
     * never the key {@code sessionExpired}), and "session is valid" is not a death notice. The earlier
     * pattern matched {@code "sessionExpired":false}, {@code "sessionTimeout":300} and "session is valid",
     * so perfectly healthy JSON responses were read as DENIED and real access went unreported. A JSON flag
     * counts only when it actually says so ({@code "sessionExpired":true}, {@code "isSessionValid":false}).
     */
    private static final Pattern SESSION_DEAD = Pattern.compile(
            "(oturum(unuz)?\\s*(sonlan|sona\\s*er|zaman\\s*aşım|geçersiz|kapan)|lütfen\\s*(tekrar|yeniden)\\s*giriş|"
            + "\\bsession\\s+(has\\s+)?(expired|ended|timed\\s*out)\\b|"
            + "\\bsession\\s+(is\\s+)?(no\\s+longer\\s+valid|not\\s+valid|invalid|not\\s+found)\\b|"
            + "\"session_?expired\"\\s*:\\s*true|\"is_?session_?(valid|alive|active)\"\\s*:\\s*false|"
            + "sessionnotfound|please\\s*(re-?)?(login|log\\s*in|sign\\s*in)\\s*again)", Pattern.CASE_INSENSITIVE);

    /**
     * Is this 2xx body really a sign-in screen or a "your session is over" notice rather than the resource?
     * A password field alone is not enough: a change-password, registration or user-edit form has one too.
     * A sign-in form has exactly ONE password input; two or more is one of those other forms.
     */
    static boolean looksLikeLoginOrDeadSession(String body) {
        if (body == null || body.isEmpty()) return false;
        if (SESSION_DEAD.matcher(body).find() || LOGIN_MARKER.matcher(body).find()) return true;
        int passwordInputs = 0;
        java.util.regex.Matcher m = PASSWORD_INPUT.matcher(body);
        while (m.find() && passwordInputs < 3) passwordInputs++;
        return passwordInputs == 1;
    }

    private static final Pattern PRIV_PATH = Pattern.compile(
            "(/umbraco(?!/api/(pagination|form))|/admin|/administrator|/manage|/management|/internal|/backoffice|"
            + "/api/[^?]*(admin|manage|internal|delete|create|update))", Pattern.CASE_INSENSITIVE);

    private static final Pattern PROTECTED_PATH = Pattern.compile(
            "(/umbraco|/admin|/manage|/internal|/backoffice|/account|/profile|/settings|/dashboard|/api/)",
            Pattern.CASE_INSENSITIVE);

    // Endpoints that are PUBLIC/benign by design — reaching them is never an access-control violation.
    // (logout/signout are idempotent & public; 404/403/error pages and assets are not "protected resources".)
    // Also PRE-AUTH endpoints (login, captcha, token issuance, warmup, language switch, register/reset):
    // anonymous access to these is CORRECT behaviour, not a flaw — flagging them was a major FP source.
    // Anchored to SPECIFIC pre-auth endpoints — NOT broad substrings. Earlier bare terms like "public",
    // "version", "language", "locale" matched real object sub-resources (/users/12/public-profile,
    // /orders/9/version, /account/7/language-preferences) and silently dropped them from access testing.
    // The status-code pages and the health checks are matched as a WHOLE path segment. As bare substrings
    // "/500" matched every object whose id starts with those digits (/api/accounts/5001/transactions,
    // /orders/4041) and "/health" matched /healthcare/…: those endpoints were dropped from every
    // access-control check, silently.
    private static final Pattern BENIGN_PATH = Pattern.compile(
            "(logout|log-?off|sign-?out|signout|/(?:404|403|401|500)(?=$|[/?.])|/error|/not-?found|favicon\\.ico|"
            + "login|captcha|get-?token|refresh-?token|get-?login|logincommunication|"
            + "warmup|warm-?up|keep-?alive|heartbeat|/ping(?=$|[/?.])|/health(?:z|-?check)?(?=$|[/?.])|"
            + "change-?language|set-?language|change-?culture|set-?culture|getculture|getlanguage|"
            + "register|sign-?up|signup|forgot-?password|reset-?password|resetpassword|/otp|verify-?email|"
            + "/public/|\\.well-known)",
            Pattern.CASE_INSENSITIVE);

    public boolean isBenignPath(String path) { return path != null && BENIGN_PATH.matcher(path).find(); }

    private static final Pattern SESSION_ENDING_PATH = Pattern.compile(
            "(logout|log-?off|sign-?out|signout|kill-?session|end-?session|revoke)", Pattern.CASE_INSENSITIVE);

    /** An endpoint that ENDS the caller's session. Replaying it under a role destroys that role's session
     *  for everything that runs after it (and for the campaigns sharing the session), so it is never replayed. */
    public boolean isSessionEndingPath(String path) {
        return endsSession(path);
    }

    /** The same rule for callers that have no oracle instance (the agent's request guard, target selection). */
    public static boolean endsSession(String path) {
        return path != null && SESSION_ENDING_PATH.matcher(path).find();
    }

    private static final int MAX_PER_TYPE = 25;

    /** Trust rank of a role by name: anonymous=0, basic user=1, editor/manager=2, admin=3. */
    public static int rank(String roleName) {
        if (roleName == null) return 1;
        String r = roleName.toLowerCase(java.util.Locale.ROOT);
        if (r.contains("anon")) return 0;
        if (r.contains("admin") || r.contains("root") || r.contains("super") || r.contains("owner")) return 3;
        if (r.contains("editor") || r.contains("author") || r.contains("manager") || r.contains("staff")
                || r.contains("operator") || r.contains("moderator")) return 2;
        return 1; // user / guest / member / customer / basic / default
    }

    public boolean isPrivilegedPath(String path) { return path != null && PRIV_PATH.matcher(path).find(); }
    public boolean isProtectedPath(String path) { return path != null && PROTECTED_PATH.matcher(path).find(); }

    /** Classify a raw response. */
    public AuthMatrix.Verdict verdict(byte[] response) {
        if (response == null) return AuthMatrix.Verdict.ERROR;
        try {
            IResponseInfo ri = helpers.analyzeResponse(response);
            int sc = ri.getStatusCode();
            int off = ri.getBodyOffset();
            String body = new String(response, off, Math.max(0, response.length - off));
            return verdict(sc, body, ri.getHeaders());
        } catch (Exception e) {
            return AuthMatrix.Verdict.ERROR;
        }
    }

    public AuthMatrix.Verdict verdict(int sc, String body, List<String> headers) {
        if (sc == 401 || sc == 403) return AuthMatrix.Verdict.DENIED;
        if (sc >= 300 && sc < 400) return AuthMatrix.Verdict.DENIED;          // redirect (often to login)
        if (sc >= 200 && sc < 300) {
            // A 200 that is actually a login page is NOT granted access.
            if (body != null && body.length() < 40000 && looksLikeLoginOrDeadSession(body)) {
                return AuthMatrix.Verdict.DENIED;
            }
            return AuthMatrix.Verdict.GRANTED;
        }
        return AuthMatrix.Verdict.DENIED; // other 4xx/5xx
    }

    /**
     * True only for an AUTHORIZATION denial: the application recognised the caller and refused THIS object
     * (403, or 404 used as "not yours"). An authentication failure (401, a redirect to login, a 2xx sign-in
     * or session-expired page) or a server error is NOT one — those say nothing about who the caller is, and
     * a session that simply died mid-run must never be mistaken for the application telling two accounts apart.
     */
    public boolean isAuthorizationDenial(byte[] response) {
        if (response == null) return false;
        try {
            int sc = helpers.analyzeResponse(response).getStatusCode();
            return sc == 403 || sc == 404;
        } catch (Exception e) {
            return false;
        }
    }

    /** Turn the filled matrix into violations. */
    public List<AuthMatrix.Violation> detectViolations(AuthMatrix matrix) {
        List<AuthMatrix.Violation> out = new ArrayList<>();
        int maxRank = 0;
        boolean hasAuthedRole = false;
        for (String role : matrix.roles) {
            maxRank = Math.max(maxRank, rank(role));
            if (!"anonymous".equalsIgnoreCase(role)) hasAuthedRole = true;
        }
        int v1 = 0, v2 = 0, v3 = 0;

        for (AuthMatrix.Row row : matrix.rows) {
            // Skip public/benign endpoints (logout, 404/error, assets): reaching them is not a violation.
            // This kills deterministic false positives like "PostLogout -> 200 = Broken Access Control".
            if (isBenignPath(row.path)) continue;

            AuthMatrix.Cell anon = row.cell("anonymous");

            // V1: anonymous reaches a protected path. REQUIRES an authenticated baseline in the matrix:
            // with an anonymous-only run there is no proof the path is actually protected (it may be
            // public by design), so "anonymous got 200" proves nothing. Suppress entirely when no
            // authenticated role exists — this killed the bulk of the unauthenticated-BAC false positives.
            if (v1 < MAX_PER_TYPE && hasAuthedRole && anon != null && anon.verdict == AuthMatrix.Verdict.GRANTED
                    && isProtectedPath(row.path)) {
                AuthMatrix.Violation viol = make(row, "Broken Access Control (Unauthenticated)", "High", 0.85,
                        I18n.t("f.ao.v1.ev", anon.status),
                        I18n.t("f.ao.v1.desc", row.method, row.path),
                        I18n.t("f.ao.v1.rem"));
                // The judge must see what the anonymous caller received, not the captured (legitimate) exchange.
                viol.unauthorizedBody = anon.bodySnippet;
                out.add(viol);
                v1++;
            }

            // Granted authenticated roles on this row.
            List<String> grantedAuthed = new ArrayList<>();
            for (String role : matrix.roles) {
                if ("anonymous".equals(role)) continue;
                AuthMatrix.Cell c = row.cell(role);
                if (c != null && c.verdict == AuthMatrix.Verdict.GRANTED) grantedAuthed.add(role);
            }

            // V2: a low-privilege role reaches a privileged path. ONE violation per row: two accounts of the same
            // role (SessionHarvester names the second "customer#2") reaching the same admin route are one bug,
            // not two findings and two AI calls. The lowest-ranked identity is shown; the others are named.
            if (v2 < MAX_PER_TYPE && isPrivilegedPath(row.path)) {
                List<String> low = new ArrayList<>();
                String shown = null;
                for (String role : grantedAuthed) {
                    if (rank(role) >= 3) continue;
                    low.add(role);
                    if (shown == null || rank(role) < rank(shown)) shown = role;
                }
                if (shown != null) {
                    AuthMatrix.Cell c = row.cell(shown);
                    String evidence = low.size() == 1
                            ? I18n.t("f.ao.v2.ev", shown, rank(shown), c.status)
                            : I18n.t("f.ao.v2.ev.many", String.join(", ", low), rank(shown), c.status, shown);
                    AuthMatrix.Violation viol = make(row, "Vertical Privilege Escalation", "High", 0.75,
                            evidence,
                            I18n.t("f.ao.v2.desc", row.method, row.path),
                            I18n.t("f.ao.v2.rem"));
                    // What the low-privilege role received, plus what an anonymous caller got as the control.
                    viol.unauthorizedBody = c.bodySnippet;
                    viol.controlBody = (anon != null ? anon.bodySnippet : null);
                    out.add(viol);
                    v2++;
                }
            }

            // V3: object-bearing endpoint reachable by >= 2 distinct identities -> AI compares bodies.
            if (v3 < MAX_PER_TYPE && row.hasResourceId && grantedAuthed.size() >= 2) {
                String a = grantedAuthed.get(0), b = grantedAuthed.get(1);
                AuthMatrix.Cell ca = row.cell(a), cb = row.cell(b);
                if (ca != null && cb != null) {
                    AuthMatrix.Violation viol = make(row, "Horizontal Access (BOLA)", "Medium", 0.5,
                            I18n.t("f.ao.v3.ev", a, b),
                            I18n.t("f.ao.v3.desc", row.method, row.path),
                            I18n.t("f.ao.v3.rem"));
                    viol.baselineBody = ca.bodySnippet;
                    viol.manipulatedBody = cb.bodySnippet;
                    viol.controlBody = (anon != null ? anon.bodySnippet : null); // negative control: what an unauth caller sees
                    out.add(viol);
                    v3++;
                }
            }
        }
        return out;
    }

    private AuthMatrix.Violation make(AuthMatrix.Row row, String type, String sev, double conf,
                                      String evidence, String desc, String remediation) {
        AuthMatrix.Violation v = new AuthMatrix.Violation();
        v.type = type; v.severity = sev; v.confidence = conf;
        v.endpoint = row.method + " " + row.path; v.url = row.url;
        v.evidence = evidence; v.description = desc; v.remediation = remediation;
        v.base = row.base;
        return v;
    }
}
