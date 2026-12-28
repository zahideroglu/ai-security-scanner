package burp;

import java.util.*;
import java.io.PrintWriter;
import org.json.JSONObject;

/**
 * Multi-Session Tester - Role-based authorization testing
 * Tests for privilege escalation, IDOR, and authorization bypass vulnerabilities
 *
 * @author Zahid Eroglu
 */
public class MultiSessionTester {

    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;
    private AiApiClient aiClient;
    private PrintWriter stdout;
    private PrintWriter stderr;

    // Session storage
    private Map<String, UserSession> sessions;
    private UserSession currentActiveSession;

    public MultiSessionTester(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers,
                             AiApiClient aiClient, PrintWriter out, PrintWriter err) {
        this.callbacks = callbacks;
        this.helpers = helpers;
        this.aiClient = aiClient;
        this.stdout = out;
        this.stderr = err;
        this.sessions = new HashMap<>();
    }

    /**
     * Add a user session for testing.
     *
     * @param bodyTokens JSON field name → value to set on every replayed JSON body, for APIs (e.g. Gateway) that
     *                   carry the session in the body (field {@code sessionToken}) rather than in a header; may be null
     * @param homeHosts  the site(s) the session belongs to. It is sent nowhere else unless the user allowed it
     *                   ({@link #allow}); a session without any is sent nowhere until then
     */
    public String addSession(String roleName, String description, Map<String, String> authTokens,
                             Map<String, String> bodyTokens, Collection<String> homeHosts) {
        String sessionId = UUID.randomUUID().toString();

        UserSession session = new UserSession();
        session.id = sessionId;
        session.roleName = roleName;
        session.description = description;
        session.authTokens = authTokens;
        session.bodyTokens = bodyTokens;
        session.createdAt = new Date();
        session.homeHosts = hosts(homeHosts);

        sessions.put(sessionId, session);

        stdout.println("[+] Session added: " + roleName + " (" + sessionId + ")"
                + (bodyTokens != null && !bodyTokens.isEmpty() ? " [body: " + bodyTokens.keySet() + "]" : ""));

        return sessionId;
    }

    /**
     * Add session from request (auto-extract tokens)
     */
    public String addSessionFromRequest(String roleName, String description, IHttpRequestResponse request) {
        Map<String, String> authTokens = extractAuthTokens(request);
        return addSession(roleName, description, authTokens, null,
                Collections.singletonList(request.getHttpService().getHost()));
    }

    // ------------------------------------------------------------------ which site a session may be sent to

    /** A session was about to go to a site it does not belong to. Nothing was sent. */
    public static final class ForeignSession extends IllegalStateException {
        ForeignSession(String role, String host) { super("'" + role + "' does not belong to " + host); }
    }

    /** A saved account: its name and the site(s) it signs in to. */
    public static final class Account {
        public final String role;
        public final Set<String> homes;

        Account(String role, Set<String> homes) { this.role = role; this.homes = homes; }

        /** "user1 (login.example.com)", for the user. The host is not for the model: it may be an unrelated site. */
        @Override public String toString() { return role + " (" + (homes.isEmpty() ? "?" : String.join(", ", homes)) + ")"; }
    }

    /** What the user allowed: this account on this other host. Lives as long as the extension is loaded. */
    private final Set<String> allowed = Collections.synchronizedSet(new HashSet<String>());

    private static String host(String h) {
        String s = h == null ? "" : h.trim().toLowerCase(Locale.ROOT);
        return s.endsWith(".") ? s.substring(0, s.length() - 1) : s;
    }

    private static Set<String> hosts(Collection<String> in) {
        Set<String> out = new TreeSet<>();
        if (in != null) for (String h : in) if (!host(h).isEmpty()) out.add(host(h));
        return out;
    }

    /** The account's site is part of the key: after the login is changed to another site the permission is void. */
    private static String permission(String role, Collection<String> homes, String host) {
        return (role == null ? "" : role.trim().toLowerCase(Locale.ROOT)) + "|" + hosts(homes) + "->" + host(host);
    }

    /** May this account's credentials be sent to {@code host}? Its own site, or one the user allowed. */
    public boolean mayUse(String role, Collection<String> homes, String host) {
        String h = host(host);
        return !h.isEmpty() && (hosts(homes).contains(h) || allowed.contains(permission(role, homes, h)));
    }

    /** Like {@link #mayUse(String, Collection, String)}; a session that carries no credentials may go anywhere. */
    public boolean mayUse(UserSession s, String host) {
        if (s == null) return false;
        boolean empty = (s.authTokens == null || s.authTokens.isEmpty()) && (s.bodyTokens == null || s.bodyTokens.isEmpty());
        return empty || mayUse(s.roleName, s.homeHosts, host);
    }

    /** The user said yes: this account may be used on {@code host} too. Call it only for an explicit answer. */
    public void allow(Account account, String host) {
        if (account != null && !host(host).isEmpty()) allowed.add(permission(account.role, account.homes, host));
    }

    /** The sessions that may be used on {@code host}. */
    public List<UserSession> sessionsFor(String host) {
        List<UserSession> out = new ArrayList<>();
        for (UserSession s : getSessions()) if (mayUse(s, host)) out.add(s);
        return out;
    }

    /** The saved accounts (login profiles and sessions) that may be used on {@code host}, or those that may not. */
    public List<Account> accounts(Collection<burp.authz.LoginProfile> profiles, String host, boolean usable) {
        Map<String, Account> out = new LinkedHashMap<>();
        List<Account> all = new ArrayList<>();
        if (profiles != null) for (burp.authz.LoginProfile p : profiles) all.add(new Account(p.roleName, hosts(p.hosts())));
        for (UserSession s : getSessions()) all.add(new Account(s.roleName, hosts(s.homeHosts)));
        for (Account a : all) {
            if (mayUse(a.role, a.homes, host) == usable) out.putIfAbsent(permission(a.role, a.homes, ""), a);
        }
        return new ArrayList<>(out.values());
    }

    /** Every way to put a session on a request goes through here. */
    private byte[] issue(byte[] request, UserSession session, String host) {
        if (session != null && !mayUse(session, host)) throw new ForeignSession(session.roleName, host);
        return replaceAuthTokens(request, session);
    }

    /**
     * Extract authentication tokens from request
     */
    private Map<String, String> extractAuthTokens(IHttpRequestResponse request) {
        Map<String, String> tokens = new HashMap<>();

        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(request);
            List<String> headers = reqInfo.getHeaders();

            for (String header : headers) {
                String lower = header.toLowerCase(java.util.Locale.ROOT);

                // Cookie header
                if (lower.startsWith("cookie:")) {
                    String cookieValue = header.substring(7).trim();
                    tokens.put("Cookie", cookieValue);
                    stdout.println("[+] Found Cookie header");
                }
                // Authorization header (Bearer, Basic, etc.)
                else if (lower.startsWith("authorization:")) {
                    String authValue = header.substring(14).trim();
                    tokens.put("Authorization", authValue);
                    stdout.println("[+] Found Authorization header");
                }
                // X-Auth-Token
                else if (lower.startsWith("x-auth-token:")) {
                    String tokenValue = header.substring(13).trim();
                    tokens.put("X-Auth-Token", tokenValue);
                    stdout.println("[+] Found X-Auth-Token header");
                }
                // X-API-Key
                else if (lower.startsWith("x-api-key:")) {
                    String keyValue = header.substring(10).trim();
                    tokens.put("X-API-Key", keyValue);
                    stdout.println("[+] Found X-API-Key header");
                }
                // X-Access-Token
                else if (lower.startsWith("x-access-token:")) {
                    String tokenValue = header.substring(15).trim();
                    tokens.put("X-Access-Token", tokenValue);
                    stdout.println("[+] Found X-Access-Token header");
                }
                // CSRF Token
                else if (lower.startsWith("x-csrf-token:")) {
                    String csrfValue = header.substring(13).trim();
                    tokens.put("X-CSRF-Token", csrfValue);
                    stdout.println("[+] Found X-CSRF-Token header");
                }
            }

            if (tokens.isEmpty()) {
                stdout.println("[!] WARNING: No authentication tokens found in request!");
                stdout.println("[!] Make sure the request contains Cookie or Authorization headers");
            }

        } catch (Exception e) {
            stderr.println("[!] Token extraction failed: " + e.getMessage());
            e.printStackTrace(stderr);
        }

        return tokens;
    }

    /**
     * Execute multi-session testing on a request
     */
    public List<SessionTestResult> executeMultiSessionTest(IHttpRequestResponse baseRequest) {
        List<SessionTestResult> results = new ArrayList<>();

        if (sessions.size() < 2) {
            stdout.println("[!] Need at least 2 sessions for multi-session testing");
            return results;
        }

        stdout.println("\n========================================");
        stdout.println("🎭 MULTI-SESSION TESTING");
        stdout.println("========================================");
        stdout.println("Sessions: " + sessions.size());
        stdout.println("Target: " + helpers.analyzeRequest(baseRequest).getUrl());
        stdout.println("========================================\n");

        // Test 1: Cross-user IDOR
        results.addAll(testCrossUserIDOR(baseRequest));

        // Test 2: Privilege Escalation
        results.addAll(testPrivilegeEscalation(baseRequest));

        // Test 3: Horizontal Authorization Bypass
        results.addAll(testHorizontalAuthBypass(baseRequest));

        // Test 4: Vertical Authorization Bypass
        results.addAll(testVerticalAuthBypass(baseRequest));

        // Test 5: Session Fixation
        results.addAll(testSessionFixation(baseRequest));

        stdout.println("\n[✓] Multi-session testing completed");
        stdout.println("[*] Total tests: " + results.size());

        int vulnerableCount = 0;
        for (SessionTestResult result : results) {
            if (result.vulnerable) {
                vulnerableCount++;
                stdout.println("    🔴 " + result.testType + ": VULNERABLE");
            }
        }

        if (vulnerableCount > 0) {
            stdout.println("\n⚠️  Found " + vulnerableCount + " authorization vulnerabilities!");
        } else {
            stdout.println("\n✅ No authorization vulnerabilities found");
        }

        stdout.println("========================================\n");

        return results;
    }

    /**
     * Test for cross-user IDOR vulnerabilities
     */
    private List<SessionTestResult> testCrossUserIDOR(IHttpRequestResponse baseRequest) {
        List<SessionTestResult> results = new ArrayList<>();

        stdout.println("[*] Testing Cross-User IDOR...");

        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(baseRequest);
            String url = reqInfo.getUrl().toString();

            // Extract user IDs or resource IDs from URL/parameters
            List<String> detectedIds = extractResourceIds(baseRequest);

            if (detectedIds.isEmpty()) {
                stdout.println("    [i] No resource IDs detected in request");
                return results;
            }

            stdout.println("    [*] Detected IDs: " + detectedIds);

            // Get baseline response (original user)
            byte[] baseResponse = baseRequest.getResponse();
            String baseResponseStr = baseResponse != null ? helpers.bytesToString(baseResponse) : "";

            // Test each session with the same resource IDs
            for (UserSession session : sessions.values()) {
                for (String resourceId : detectedIds) {
                    // Replace auth tokens and send request
                    byte[] modifiedRequest = issue(baseRequest.getRequest(), session, baseRequest.getHttpService().getHost());
                    IHttpRequestResponse testResponse = callbacks.makeHttpRequest(
                        baseRequest.getHttpService(),
                        modifiedRequest
                    );

                    // Analyze response
                    if (testResponse.getResponse() != null) {
                        IResponseInfo respInfo = helpers.analyzeResponse(testResponse.getResponse());
                        String testResponseStr = helpers.bytesToString(testResponse.getResponse());

                        // Check if successful access
                        if (respInfo.getStatusCode() == 200) {
                            // Compare responses
                            boolean different = !testResponseStr.equals(baseResponseStr);
                            boolean hasData = testResponseStr.length() > 1000;

                            if (hasData) {
                                // Potential IDOR vulnerability!
                                SessionTestResult result = new SessionTestResult();
                                result.testType = "Cross-User IDOR";
                                result.vulnerable = true;
                                result.severity = "High";
                                result.session1 = "Original User";
                                result.session2 = session.roleName;
                                result.evidence = "Session '" + session.roleName +
                                                "' can access resource ID: " + resourceId;
                                result.description = "User can access another user's resources without proper authorization checks.";
                                result.remediation = "Implement server-side authorization checks to verify that the authenticated user has permission to access the requested resource.";

                                results.add(result);

                                stdout.println("    🔴 IDOR FOUND: " + session.roleName +
                                             " accessed resource: " + resourceId);
                            }
                        }
                    }
                }
            }

        } catch (Exception e) {
            stderr.println("[!] IDOR test error: " + e.getMessage());
        }

        return results;
    }

    /**
     * Test for privilege escalation
     */
    private List<SessionTestResult> testPrivilegeEscalation(IHttpRequestResponse baseRequest) {
        List<SessionTestResult> results = new ArrayList<>();

        stdout.println("[*] Testing Privilege Escalation...");

        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(baseRequest);
            String url = reqInfo.getUrl().toString().toLowerCase(java.util.Locale.ROOT);

            // Check if this is a privileged endpoint
            boolean isPrivilegedEndpoint = url.contains("/admin") ||
                                         url.contains("/management") ||
                                         url.contains("/control") ||
                                         url.contains("/dashboard");

            if (!isPrivilegedEndpoint) {
                stdout.println("    [i] Not a privileged endpoint");
                return results;
            }

            // Find low-privilege sessions
            List<UserSession> lowPrivSessions = new ArrayList<>();
            for (UserSession session : sessions.values()) {
                String role = session.roleName.toLowerCase(java.util.Locale.ROOT);
                if (role.contains("user") || role.contains("guest") ||
                    role.contains("basic") || role.contains("member")) {
                    lowPrivSessions.add(session);
                }
            }

            // Test each low-privilege session
            for (UserSession session : lowPrivSessions) {
                byte[] modifiedRequest = issue(baseRequest.getRequest(), session, baseRequest.getHttpService().getHost());
                IHttpRequestResponse testResponse = callbacks.makeHttpRequest(
                    baseRequest.getHttpService(),
                    modifiedRequest
                );

                if (testResponse.getResponse() != null) {
                    IResponseInfo respInfo = helpers.analyzeResponse(testResponse.getResponse());

                    // If low-privilege user gets 200 OK on admin endpoint
                    if (respInfo.getStatusCode() == 200) {
                        SessionTestResult result = new SessionTestResult();
                        result.testType = "Privilege Escalation";
                        result.vulnerable = true;
                        result.severity = "Critical";
                        result.session1 = "Admin";
                        result.session2 = session.roleName;
                        result.evidence = "Low-privilege user '" + session.roleName +
                                        "' accessed admin endpoint: " + url;
                        result.description = "Low-privilege user can access administrative functions.";
                        result.remediation = "Implement role-based access control (RBAC) on the server side.";

                        results.add(result);

                        stdout.println("    🔴 PRIVILEGE ESCALATION: " + session.roleName +
                                     " accessed admin endpoint");
                    }
                }
            }

        } catch (Exception e) {
            stderr.println("[!] Privilege escalation test error: " + e.getMessage());
        }

        return results;
    }

    /**
     * Test for horizontal authorization bypass
     */
    private List<SessionTestResult> testHorizontalAuthBypass(IHttpRequestResponse baseRequest) {
        List<SessionTestResult> results = new ArrayList<>();

        stdout.println("[*] Testing Horizontal Authorization Bypass...");

        try {
            // Get sessions with same privilege level
            Map<String, List<UserSession>> sessionsByRole = new HashMap<>();
            for (UserSession session : sessions.values()) {
                String role = session.roleName.toLowerCase(java.util.Locale.ROOT);
                if (!sessionsByRole.containsKey(role)) {
                    sessionsByRole.put(role, new ArrayList<>());
                }
                sessionsByRole.get(role).add(session);
            }

            // Test between users of same role
            for (List<UserSession> sameLevelSessions : sessionsByRole.values()) {
                if (sameLevelSessions.size() < 2) continue;

                UserSession user1 = sameLevelSessions.get(0);
                UserSession user2 = sameLevelSessions.get(1);

                // User2 tries to access User1's request
                byte[] modifiedRequest = issue(baseRequest.getRequest(), user2, baseRequest.getHttpService().getHost());
                IHttpRequestResponse testResponse = callbacks.makeHttpRequest(
                    baseRequest.getHttpService(),
                    modifiedRequest
                );

                if (testResponse.getResponse() != null) {
                    IResponseInfo respInfo = helpers.analyzeResponse(testResponse.getResponse());

                    if (respInfo.getStatusCode() == 200) {
                        // Check if response contains user-specific data
                        String responseStr = helpers.bytesToString(testResponse.getResponse());

                        // Simple heuristic: if response is substantial, might be vulnerable
                        if (responseStr.length() > 1000) {
                            SessionTestResult result = new SessionTestResult();
                            result.testType = "Horizontal Authorization Bypass";
                            result.vulnerable = true;
                            result.severity = "High";
                            result.session1 = user1.roleName;
                            result.session2 = user2.roleName;
                            result.evidence = user2.roleName + " can access " + user1.roleName + "'s resources";
                            result.description = "Users at the same privilege level can access each other's resources.";
                            result.remediation = "Implement user-specific authorization checks.";

                            results.add(result);
                        }
                    }
                }
            }

        } catch (Exception e) {
            stderr.println("[!] Horizontal auth bypass test error: " + e.getMessage());
        }

        return results;
    }

    /**
     * Test for vertical authorization bypass
     */
    private List<SessionTestResult> testVerticalAuthBypass(IHttpRequestResponse baseRequest) {
        List<SessionTestResult> results = new ArrayList<>();

        stdout.println("[*] Testing Vertical Authorization Bypass...");

        try {
            // Try unauthenticated access
            byte[] requestWithoutAuth = removeAuthTokens(baseRequest.getRequest());
            IHttpRequestResponse unauthResponse = callbacks.makeHttpRequest(
                baseRequest.getHttpService(),
                requestWithoutAuth
            );

            if (unauthResponse.getResponse() != null) {
                IResponseInfo respInfo = helpers.analyzeResponse(unauthResponse.getResponse());

                if (respInfo.getStatusCode() == 200) {
                    SessionTestResult result = new SessionTestResult();
                    result.testType = "Vertical Authorization Bypass";
                    result.vulnerable = true;
                    result.severity = "Critical";
                    result.session1 = "Authenticated User";
                    result.session2 = "Unauthenticated";
                    result.evidence = "Protected resource accessible without authentication";
                    result.description = "Protected endpoint can be accessed without authentication.";
                    result.remediation = "Enforce authentication on all protected endpoints.";

                    results.add(result);

                    stdout.println("    🔴 VERTICAL BYPASS: Unauthenticated access successful");
                }
            }

        } catch (Exception e) {
            stderr.println("[!] Vertical auth bypass test error: " + e.getMessage());
        }

        return results;
    }

    /**
     * Test for session fixation
     */
    private List<SessionTestResult> testSessionFixation(IHttpRequestResponse baseRequest) {
        List<SessionTestResult> results = new ArrayList<>();

        stdout.println("[*] Testing Session Fixation...");

        // This is a simplified test - full session fixation testing requires login flow
        stdout.println("    [i] Session fixation test requires login flow (not implemented)");

        return results;
    }

    /**
     * The request re-issued as {@code session}: the original caller's credential headers are removed and
     * the session's tokens put in their place. The body is passed through byte for byte.
     */
    private byte[] replaceAuthTokens(byte[] request, UserSession session) {
        if (request == null) return null;
        byte[] out = rewriteCredentialHeaders(request, session == null ? null : session.authTokens);
        // Body-carried session (e.g. Gateway sessionToken): set the configured JSON field(s) too.
        if (session != null && session.bodyTokens != null && !session.bodyTokens.isEmpty()) {
            out = injectBodyTokens(out, session.bodyTokens);
        }
        return out;
    }

    private static final byte[] HEADER_END = {'\r', '\n', '\r', '\n'};

    /** Header names that carry the caller's identity. Compared lower-case, with the colon. */
    private static final String[] CREDENTIAL_HEADERS = {
            "cookie:", "authorization:", "x-auth-token:", "x-api-key:", "x-access-token:"};

    private static boolean isCredentialHeader(String line) {
        String lower = line.toLowerCase(java.util.Locale.ROOT);
        for (String h : CREDENTIAL_HEADERS) if (lower.startsWith(h)) return true;
        return false;
    }

    /**
     * Rebuild the header block of {@code request}: drop every credential header, then add {@code tokens}
     * (none = an anonymous request) right after the request line. Only the header block is touched.
     *
     * The block always ends with its blank line. It used to be rebuilt by splitting the WHOLE request on
     * CRLF and joining it again, which lost that blank line for any request without a body — every GET —
     * so the server kept waiting for more headers and the replay hung until the timeout. The same join
     * also added two bytes to every body and could drop body lines that looked like a credential header.
     */
    static byte[] rewriteCredentialHeaders(byte[] request, Map<String, String> tokens) {
        int sep = indexOf(request, HEADER_END);
        int headLen = sep >= 0 ? sep : request.length;      // no separator: the whole thing is headers
        int bodyStart = sep >= 0 ? sep + HEADER_END.length : request.length;
        String head = new String(request, 0, headLen, java.nio.charset.StandardCharsets.ISO_8859_1);

        StringBuilder sb = new StringBuilder(headLen + 256);
        boolean requestLine = true;
        for (String line : head.split("\r\n")) {
            if (requestLine) {
                requestLine = false;
                sb.append(line).append("\r\n");
                if (tokens != null) {
                    for (Map.Entry<String, String> e : tokens.entrySet()) {
                        String name = sanitizeHeaderName(e.getKey());
                        if (name.isEmpty()) continue;
                        sb.append(name).append(": ").append(sanitizeHeaderValue(e.getValue())).append("\r\n");
                    }
                }
                continue;
            }
            if (line.isEmpty() || isCredentialHeader(line)) continue;
            sb.append(line).append("\r\n");
        }
        sb.append("\r\n");

        byte[] newHead = sb.toString().getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        byte[] out = new byte[newHead.length + (request.length - bodyStart)];
        System.arraycopy(newHead, 0, out, 0, newHead.length);
        System.arraycopy(request, bodyStart, out, newHead.length, request.length - bodyStart);
        return out;
    }

    private static int indexOf(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= hay.length; i++) {
            for (int j = 0; j < needle.length; j++) if (hay[i + j] != needle[j]) continue outer;
            return i;
        }
        return -1;
    }

    /**
     * Set {@code bodyTokens} (JSON field → value) inside a request's JSON body and fix Content-Length.
     * Used for APIs that carry the session in the body. A field already present (at any depth) is
     * overwritten; if absent everywhere it is added at the top level so the session still applies.
     */
    private byte[] injectBodyTokens(byte[] request, Map<String, String> bodyTokens) {
        try {
            IRequestInfo ri = helpers.analyzeRequest(request);
            int off = ri.getBodyOffset();
            if (off <= 0 || off >= request.length) return request;
            String body = new String(request, off, request.length - off, "UTF-8");
            if (!body.trim().startsWith("{")) return request; // only JSON object bodies
            JSONObject o = new JSONObject(body);
            for (Map.Entry<String, String> e : bodyTokens.entrySet()) {
                if (!setJsonFieldRecursive(o, e.getKey(), e.getValue())) {
                    o.put(e.getKey(), e.getValue());
                }
            }
            return helpers.buildHttpMessage(ri.getHeaders(), o.toString().getBytes("UTF-8"));
        } catch (Exception e) {
            return request; // unparseable body → leave it (fail-open)
        }
    }

    /** Overwrite {@code key} wherever it appears in the object tree; returns true if it set at least one. */
    private boolean setJsonFieldRecursive(JSONObject o, String key, String value) {
        boolean set = false;
        if (o.has(key)) { o.put(key, value); set = true; }
        for (Iterator<String> it = o.keys(); it.hasNext(); ) {
            Object v = o.opt(it.next());
            if (v instanceof JSONObject) set |= setJsonFieldRecursive((JSONObject) v, key, value);
        }
        return set;
    }

    /**
     * Replay the given base request under another identity's auth tokens and
     * return the live response. Used by the agentic pentester for BOLA / privilege
     * escalation: same request, different session, compare the result.
     *
     * @throws ForeignSession when the session does not belong to the request's host
     */
    public IHttpRequestResponse replayAs(IHttpRequestResponse base, UserSession session) {
        byte[] modified = issue(base.getRequest(), session, base.getHttpService().getHost());
        return callbacks.makeHttpRequest(base.getHttpService(), modified);
    }

    /**
     * Build (do NOT send) a copy of {@code request} with this session's auth tokens applied — header
     * tokens (Cookie/Authorization/…) AND body-carried tokens (e.g. Gateway {@code sessionToken}).
     * Lets another scanner (single-session IDOR) run on a FRESH session instead of the seed's dead one.
     *
     * @param host where the request will be sent
     * @throws ForeignSession when the session does not belong to {@code host}
     */
    public byte[] applySession(byte[] request, UserSession session, String host) {
        if (request == null || session == null) return request;
        try {
            return issue(request, session, host);
        } catch (ForeignSession e) {
            throw e;
        } catch (Exception e) {
            return request;
        }
    }

    /** Build (do NOT send) a copy of {@code request} without the caller's credential headers (an anonymous caller). */
    public byte[] withoutCredentials(byte[] request) { return removeAuthTokens(request); }

    private static String sanitizeHeaderValue(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\r", "").replace("\n", "");
    }

    /** A header name can no more carry a line break than a value can. */
    private static String sanitizeHeaderName(String name) {
        return name == null ? "" : name.replace("\r", "").replace("\n", "").trim();
    }

    /**
     * The request with the caller's credential headers removed (an anonymous replay).
     */
    private byte[] removeAuthTokens(byte[] request) {
        if (request == null) return null;
        return rewriteCredentialHeaders(request, null);
    }

    /**
     * Extract resource IDs from request
     */
    private List<String> extractResourceIds(IHttpRequestResponse request) {
        List<String> ids = new ArrayList<>();

        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(request);
            String url = reqInfo.getUrl().toString();

            // Extract numeric IDs from URL
            String[] parts = url.split("/");
            for (String part : parts) {
                if (part.matches("\\d+")) {
                    ids.add(part);
                }
            }

            // Extract IDs from parameters
            List<IParameter> params = reqInfo.getParameters();
            for (IParameter param : params) {
                String name = param.getName().toLowerCase(java.util.Locale.ROOT);
                if (name.contains("id") || name.contains("user") || name.contains("account")) {
                    ids.add(param.getValue());
                }
            }

        } catch (Exception e) {
            // Ignore
        }

        return ids;
    }

    /**
     * Get all sessions
     */
    public List<UserSession> getSessions() {
        return new ArrayList<>(sessions.values());
    }

    /** True if a session minted from this login profile is registered (its description says "login-profili"). */
    public boolean hasSessionOf(burp.authz.LoginProfile p) {
        for (UserSession s : getSessions()) {
            if (s.description != null && s.description.contains("login-profili") && s.roleName != null
                    && s.roleName.equalsIgnoreCase(p.roleName) && s.homeHosts.equals(hosts(p.hosts()))) return true;
        }
        return false;
    }

    /**
     * Remove session
     */
    public void removeSession(String sessionId) {
        sessions.remove(sessionId);
        stdout.println("[-] Session removed: " + sessionId);
    }

    /**
     * Clear all sessions
     */
    public void clearSessions() {
        sessions.clear();
        stdout.println("[*] All sessions cleared");
    }

    /**
     * User Session class
     */
    public static class UserSession {
        public String id;
        public String roleName; // Admin, User, Guest, etc.
        public String description;
        public Map<String, String> authTokens; // Cookie, Authorization, etc.
        public Map<String, String> bodyTokens; // JSON body field → value (body-carried session, e.g. gateway sessionToken)
        public Date createdAt;
        /** The site(s) this session belongs to; its credentials go nowhere else without the user's permission. */
        public Set<String> homeHosts = Collections.emptySet();
        /**
         * A request this identity was seen making (null when unknown). It is the reference for "is this
         * session still logged in": a request of the identity's own, not whichever endpoint a run starts with.
         * In memory only — never stored.
         */
        public transient IHttpRequestResponse sample;
    }

    /**
     * Session Test Result class
     */
    public static class SessionTestResult {
        public String testType; // IDOR, Privilege Escalation, etc.
        public boolean vulnerable;
        public String severity; // Critical, High, Medium, Low
        public String session1; // First session role
        public String session2; // Second session role
        public String evidence;
        public String description;
        public String remediation;
    }
}
