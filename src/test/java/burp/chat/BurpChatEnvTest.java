package burp.chat;

import burp.*;
import burp.ai.AIFalsePositiveFilter;
import burp.ai.AITestingAgent;
import burp.chat.ChatTool.Risk;
import burp.engine.AgentControl;
import burp.engine.SharedRateLimiter;
import burp.spec.SyntheticHttpRequestResponse;
import burp.task.ScanOps;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** What the conversation's tools may do on their own, and what they refuse whatever the model asks. */
class BurpChatEnvTest {

    private static final IHttpService BANK = service("bank.test"), OTHER = service("other.test");

    private final IBurpExtenderCallbacks cb = mock(IBurpExtenderCallbacks.class);
    private final IExtensionHelpers helpers = mock(IExtensionHelpers.class);
    private final Settings settings = mock(Settings.class);
    private final ScanManager scans = mock(ScanManager.class);
    private final SharedRateLimiter limiter = mock(SharedRateLimiter.class);
    /** The real thing, so that which account may go where is decided by the code that ships. */
    private final MultiSessionTester sessions = spy(new MultiSessionTester(cb, helpers, null,
            new java.io.PrintWriter(new java.io.StringWriter()), new java.io.PrintWriter(new java.io.StringWriter())));
    private final AITestingAgent builder = mock(AITestingAgent.class);
    private final AIFalsePositiveFilter verifier = mock(AIFalsePositiveFilter.class);
    private final ScanOps ops = mock(ScanOps.class);
    private final ChatTool.Progress progress = new ChatTool.Progress() {
        @Override public boolean stopped() { return false; }
        @Override public void note(String l) { }
    };
    private BurpChatEnv env;
    private BurpChatEnv.Services services;
    private Conversation talk;

    private static IHttpService service(final String host) {
        return new IHttpService() {
            @Override public String getHost() { return host; }
            @Override public int getPort() { return 443; }
            @Override public String getProtocol() { return "https"; }
        };
    }

    private static byte[] b(String s) { return s.replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8); }

    private static SyntheticHttpRequestResponse msg(IHttpService s, String req, String resp) {
        SyntheticHttpRequestResponse m = new SyntheticHttpRequestResponse(b(req), s);
        if (resp != null) m.setResponse(b(resp));
        return m;
    }

    private static final String GET = "GET /api/orders/41 HTTP/1.1\nHost: bank.test\nCookie: sid=s3cr3tvalue\n\n";
    private static final String OK = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":41,\"owner\":\"ayse\",\"iban\":\"TR330006100519786457841326\"}";

    private IRequestInfo request(IHttpService svc, byte[] raw) throws Exception {
        String s = new String(raw, StandardCharsets.UTF_8);
        int cut = s.indexOf("\r\n\r\n");
        List<String> headers = new ArrayList<>(Arrays.asList(s.substring(0, cut).split("\r\n")));
        String[] line = headers.get(0).split(" ");
        IRequestInfo i = mock(IRequestInfo.class);
        when(i.getMethod()).thenReturn(line[0]);
        when(i.getHeaders()).thenReturn(headers);
        when(i.getBodyOffset()).thenReturn(cut + 4);
        when(i.getParameters()).thenReturn(Collections.<IParameter>emptyList());
        when(i.getUrl()).thenReturn(new URL("https://" + (svc == null ? "x" : svc.getHost()) + line[1]));
        return i;
    }

    @BeforeEach void setUp() throws Exception {
        ScanLogger.get().setEnabled(false); // a test run must not write into the user's scan log
        when(helpers.analyzeRequest(any(IHttpRequestResponse.class))).thenAnswer(a -> {
            IHttpRequestResponse r = a.getArgument(0); return request(r.getHttpService(), r.getRequest()); });
        when(helpers.analyzeRequest(any(IHttpService.class), any(byte[].class))).thenAnswer(a -> request(a.getArgument(0), a.getArgument(1)));
        when(helpers.analyzeResponse(any(byte[].class))).thenAnswer(a -> {
            String s = new String((byte[]) a.getArgument(0), StandardCharsets.UTF_8);
            IResponseInfo i = mock(IResponseInfo.class);
            when(i.getStatusCode()).thenReturn((short) Integer.parseInt(s.split(" ")[1]));
            when(i.getBodyOffset()).thenReturn(s.indexOf("\r\n\r\n") + 4);
            return i;
        });
        when(helpers.buildHttpMessage(anyList(), any(byte[].class))).thenAnswer(a ->
                (String.join("\r\n", a.<List<String>>getArgument(0)) + "\r\n\r\n" + new String((byte[]) a.getArgument(1), StandardCharsets.UTF_8))
                        .getBytes(StandardCharsets.UTF_8));
        when(cb.isInScope(any(URL.class))).thenAnswer(a -> ((URL) a.getArgument(0)).getHost().equals("bank.test"));
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[]{msg(BANK, GET, OK), msg(OTHER, GET.replace("bank.test", "other.test"), OK)});
        when(settings.isAgentAllowRawRequest()).thenReturn(true);
        when(settings.isAgentUseMultiSession()).thenReturn(true);
        when(settings.getAgentApprovalSendRequest()).thenReturn(AgentControl.ToolPolicy.MODE);
        when(settings.getAgentApprovalReplay()).thenReturn(AgentControl.ToolPolicy.MODE);
        when(scans.getGlobalRateLimiter()).thenReturn(limiter);
        MultiSessionTester.UserSession u = new MultiSessionTester.UserSession();
        u.roleName = "mehmet";
        u.sample = msg(BANK, GET, OK);
        u.authTokens = Collections.singletonMap("Cookie", "sid=0therv4lue");
        u.homeHosts = Collections.singleton("bank.test");
        doReturn(Collections.singletonList(u)).when(sessions).getSessions();
        doAnswer(a -> b(GET.replace("s3cr3tvalue", "0therv4lue"))).when(sessions).applySession(any(byte[].class), any(), anyString());

        BurpChatEnv.Services x = new BurpChatEnv.Services();
        x.callbacks = cb; x.helpers = helpers; x.settings = () -> settings; x.scans = scans; x.ops = ops;
        x.sessions = sessions; x.requests = builder; x.verifier = verifier;
        x.seeds = h -> msg(h.equals("other.test") ? OTHER : BANK, GET, OK);
        x.findings = ArrayList::new;
        services = x;
        env = new BurpChatEnv(x, "t");
        talk = new Conversation(t -> "", env, 20_000, 5);
        talk.setTarget("bank.test");
    }

    /** Save the task and go on in a new Burp whose history is empty. */
    private void restart() {
        Blobs b = new Blobs();
        JSONObject saved = new JSONObject(talk.save(b).toString());
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[0]);
        env = new BurpChatEnv(services, "t");
        talk = new Conversation(t -> "", env, 20_000, 5);
        talk.load(saved, Blobs.read(new JSONObject(b.write().toString())));
    }

    private ChatTool.Call prepare(String tool, String args) throws Exception {
        for (ChatTool t : env.tools(talk)) if (t.name().equals(tool)) return t.prepare(new JSONObject(args));
        throw new AssertionError(tool);
    }
    private ChatTool.Result run(String tool, String args) throws Exception { return prepare(tool, args).run(progress); }
    private String refused(String tool, String args) {
        String m = assertThrows(ChatTool.Refused.class, () -> run(tool, args)).getMessage();
        verify(cb, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
        return m;
    }
    private static String raw(String id, String request) { return new JSONObject().put("id", id).put("raw", request).toString(); }

    @Test void whatTheModelReadsHasNoSessionValues() throws Exception {
        assertTrue(run("traffic", "{}").forModel.contains("h1 GET /api/orders/41"));
        String shown = run("read", "{\"id\":\"h1\",\"part\":\"request\"}").forModel;
        assertTrue(shown.contains("sid="));
        assertFalse(shown.contains("s3cr3tvalue"));
        assertFalse(prepare("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}").preview().contains("0therv4lue"));
        assertFalse(env.systemPrompt(talk).contains("s3cr3tvalue"));
    }

    @Test void aMaskedHeaderGetsItsRealValueBackWhenSent() throws Exception {
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, OK));
        ChatTool.Result r = run("send", raw("h1", "GET /api/orders/42 HTTP/1.1\nHost: bank.test\nCookie: sid=<redacted>\n\n"));
        ArgumentCaptor<byte[]> sent = ArgumentCaptor.forClass(byte[].class);
        verify(cb).makeHttpRequest(eq(BANK), sent.capture());
        assertTrue(new String(sent.getValue(), StandardCharsets.UTF_8).contains("Cookie: sid=s3cr3tvalue"));
        assertEquals("r1", r.id);
        refusedAfter(() -> run("send", raw("h1", "GET /x HTTP/1.1\nHost: bank.test\nX-Auth-Token: <redacted>\n\n")));
    }
    private static void refusedAfter(org.junit.jupiter.api.function.Executable e) { assertThrows(ChatTool.Refused.class, e); }

    @Test void nothingLeavesTheScopeWhateverTheRequestSays() {
        assertTrue(refused("send", raw("h2", "GET /a HTTP/1.1\nHost: other.test\n\n")).contains("scope"));
        assertTrue(refused("send", raw("h1", "GET https://other.test/a HTTP/1.1\nHost: other.test\n\n")).length() > 0);
        refused("replay_as", "{\"id\":\"h2\",\"identity\":\"anonymous\"}");
        refused("scan", "{\"kind\":\"crawl\",\"host\":\"other.test\"}");
    }

    @Test void destructiveMethodsAreRefusedEvenInATestEnvironment() {
        talk.setTestEnv(true);
        refused("send", raw("h1", "DELETE /api/orders/41 HTTP/1.1\nHost: bank.test\n\n"));
        refused("send", raw("h1", "GET /api/orders/41 HTTP/1.1\nHost: bank.test\nX-HTTP-Method-Override: DELETE\n\n"));
    }

    @Test void aPostIsAWriteAndAGetIsARead() throws Exception {
        assertEquals(Risk.READ, prepare("send", raw("h1", "GET /a HTTP/1.1\nHost: bank.test\n\n")).risk());
        assertEquals(Risk.WRITE, prepare("send", raw("h1", "POST /a HTTP/1.1\nHost: bank.test\n\nx=1")).risk());
        verify(cb, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test void theTestEnvironmentYesCoversOnlyTheTasksOwnTarget() throws Exception {
        when(cb.isInScope(any(URL.class))).thenReturn(true);
        talk.setTestEnv(true);
        assertEquals(Risk.WRITE, prepare("send", raw("h1", "POST /a HTTP/1.1\nHost: bank.test\n\nx=1")).risk());
        assertEquals(Risk.SCOPE, prepare("send", raw("h2", "POST /a HTTP/1.1\nHost: other.test\n\nx=1")).risk());
        assertEquals(Risk.SCAN, prepare("scan", "{\"kind\":\"matrix\",\"host\":\"other.test\"}").risk());
    }

    @Test void aHostBehindAnOpenWafBreakerGetsNothing() {
        when(limiter.isHostBlocked("bank.test")).thenReturn(true);
        assertTrue(refused("send", raw("h1", "GET /a HTTP/1.1\nHost: bank.test\n\n")).contains("WAF"));
    }

    private static burp.authz.LoginProfile profile(String role, String url) {
        burp.authz.LoginProfile p = new burp.authz.LoginProfile();
        p.roleName = role; p.loginUrl = url; p.username = "u-" + role; p.password = "pw-not-real";
        return p;
    }

    @Test void credentialsGoToAnotherHostOnlyAfterAYes() throws Exception {
        String replay = "{\"id\":\"h2\",\"identity\":\"mehmet\"}";
        assertEquals(Risk.READ, prepare("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}").risk());
        when(cb.isInScope(any(URL.class))).thenReturn(true);
        doAnswer(a -> a.getArgument(0)).when(sessions).applySession(any(byte[].class), any(), anyString());
        assertTrue(refused("replay_as", replay).contains("use_accounts"));

        ChatTool.Call c = prepare("use_accounts", "{\"host\":\"other.test\"}");
        assertEquals(Risk.SCOPE, c.risk());
        for (AgentControl.Mode m : AgentControl.Mode.values()) {
            assertEquals(AgentControl.Verdict.ASK, ChatPolicy.decide(m, null, c.risk(), true), "" + m);
        }
        assertFalse(ChatPolicy.rememberable(c.risk(), true));
        assertTrue(c.preview().contains("mehmet") && c.preview().contains("bank.test") && c.preview().contains("other.test"), c.preview());
        assertFalse(c.preview().contains("0therv4lue"));
        refused("replay_as", replay); // asking is not a yes

        c.run(progress);
        assertEquals(Risk.READ, prepare("replay_as", replay).risk());
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[]{msg(BANK, GET, OK), msg(OTHER, GET, OK),
                msg(service("third.test"), GET.replace("bank.test", "third.test"), OK)});
        assertTrue(refused("replay_as", "{\"id\":\"h3\",\"identity\":\"mehmet\"}").contains("use_accounts")); // the yes was for other.test only
    }

    @Test void theModelLearnsThatForeignAccountsExistButNotWhose() throws Exception {
        when(settings.getLoginProfiles()).thenReturn(Arrays.asList(profile("user1", "https://login.bank.test/in"),
                profile("shopper", "https://other.test/in")));
        talk.setTarget("other.test");
        String prompt = env.systemPrompt(talk);
        assertTrue(prompt.contains("[shopper]") && prompt.contains("2 more belong to another site"), prompt);
        String listed = run("identities", "{}").forModel;
        for (String s : new String[]{prompt, listed}) {
            assertFalse(s.contains("user1") || s.contains("mehmet") || s.contains("bank.test") || s.contains("pw-not-real"), s);
        }
    }

    @Test void theScanCardSaysWhoSignsInAndWhoDoesNot() throws Exception {
        when(cb.isInScope(any(URL.class))).thenReturn(true);
        when(settings.getLoginProfiles()).thenReturn(Arrays.asList(profile("shopper", "https://other.test/in"),
                profile("user1", "https://login.bank.test/in")));
        String card = prepare("scan", "{\"kind\":\"matrix\",\"host\":\"other.test\"}").preview();
        String foreign = card.substring(card.indexOf(burp.i18n.I18n.t("chat.scan.otheraccounts", "").trim()));
        assertTrue(foreign.contains("user1 (login.bank.test)") && foreign.contains("mehmet (bank.test)"), card);
        assertFalse(foreign.contains("shopper"), card);
        assertTrue(card.contains("shopper (other.test)"), card);
        assertFalse(card.contains("pw-not-real") || card.contains("u-shopper"), card);
        assertFalse(prepare("scan", "{\"kind\":\"javascript\"}").preview().contains("mehmet"), "it signs nobody in");
    }

    @Test void withoutForeignAccountsThereIsNothingToAsk() {
        assertTrue(refused("use_accounts", "{\"host\":\"bank.test\"}").contains("mehmet"));
    }

    @Test void afterTheYesTheIdentitiesAreWorkedOutAgain() throws Exception {
        when(cb.isInScope(any(URL.class))).thenReturn(true);
        run("scan", "{\"kind\":\"identities\",\"host\":\"other.test\"}");
        run("use_accounts", "{\"host\":\"other.test\"}");
        run("scan", "{\"kind\":\"matrix\",\"host\":\"other.test\"}");
        verify(ops, times(2)).prepareIdentities(any(), any());
    }

    @Test void wideningTheScopeIsAskedInEveryMode() throws Exception {
        ChatTool.Call c = prepare("add_scope", "{\"host\":\"other.test\"}");
        assertEquals(Risk.SCOPE, c.risk());
        verify(cb, never()).includeInScope(any(URL.class));
        c.run(progress);
        verify(cb).includeInScope(new URL("https://other.test/"));
    }

    @Test void aScanWritesOnlyInATestEnvironment() throws Exception {
        assertEquals(Risk.SCAN, prepare("scan", "{\"kind\":\"matrix\"}").risk());
        run("scan", "{\"kind\":\"matrix\"}");
        verify(ops).authorizationMatrix(any(), anyList(), anyList(), eq(false), any());
        talk.setTestEnv(true);
        assertEquals(Risk.WRITE, prepare("scan", "{\"kind\":\"access\"}").risk());
        assertEquals(Risk.SCAN, prepare("scan", "{\"kind\":\"crawl\"}").risk());
    }

    private static AIFalsePositiveFilter.ValidationResult verdict(boolean valid, boolean unavailable) {
        AIFalsePositiveFilter.ValidationResult v = new AIFalsePositiveFilter.ValidationResult();
        v.isValidVulnerability = valid; v.verificationUnavailable = unavailable; v.reasoning = "neden";
        return v;
    }

    private static final String CLAIM = "{\"type\":\"IDOR\",\"severity\":\"High\",\"description\":\"d\",\"evidence_id\":\"%s\"}";

    @Test void aFindingNeedsAComparedResponseTheAgentGotItself() throws Exception {
        refused("report_finding", String.format(CLAIM, "h1"));
        refused("report_finding", String.format(CLAIM, "r1"));
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, OK));
        run("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}");
        assertTrue(assertThrows(ChatTool.Refused.class, () -> run("report_finding", String.format(CLAIM, "r1"))).getMessage().contains("compare"));
        verify(scans, never()).reportFindingDeduped(any(), any(), any(), any(), any());
    }

    @Test void aFindingTheCheckRefutesIsNotFiledAndAnUnavailableCheckLeavesItForReview() throws Exception {
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, OK));
        when(scans.reportFindingDeduped(any(), any(), any(), any(), any())).thenReturn(true);
        run("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}");
        run("compare", "{\"left\":\"h1\",\"right\":\"r1\"}");

        when(verifier.verifyFinding(any(), any(), any(), any(), any())).thenReturn(verdict(false, false));
        assertTrue(run("report_finding", String.format(CLAIM.replace("IDOR", "Business Logic"), "r1")).findings.isEmpty());
        verify(scans, never()).reportFindingDeduped(any(), any(), any(), any(), any());

        when(verifier.verifyFinding(any(), any(), any(), any(), any())).thenReturn(verdict(false, true));
        List<Finding> f = run("report_finding", String.format(CLAIM, "r1")).findings;
        assertEquals(1, f.size());
        assertTrue(f.get(0).isForReview());

        when(verifier.verifyFinding(any(), any(), any(), any(), any())).thenReturn(verdict(true, false));
        f = run("report_finding", String.format(CLAIM.replace("IDOR", "Business Logic"), "r1")).findings;
        assertTrue(f.get(0).isForReview(), "a model agreeing with a model is not proof");
    }

    @Test void theApprovedBytesAreTheSentBytesAndTheChangeMustChangeSomething() throws Exception {
        when(builder.buildModifiedRequest(any(), any())).thenReturn(b(GET));
        refused("send", "{\"id\":\"h1\",\"change\":{\"location\":\"path\",\"target\":\"9\",\"value\":\"8\"}}");
        byte[] changed = b(GET.replace("41", "42"));
        when(builder.buildModifiedRequest(any(), any())).thenReturn(changed);
        ChatTool.Call c = prepare("send", "{\"id\":\"h1\",\"change\":{\"location\":\"path\",\"target\":\"41\",\"value\":\"42\"}}");
        assertTrue(c.preview().contains("/api/orders/42"));
        c.run(progress);
        verify(cb).makeHttpRequest(BANK, changed);
        JSONArray also = new JSONArray();
        for (int i = 0; i < 4; i++) also.put(new JSONObject().put("location", "header").put("target", "X").put("value", "1"));
        refusedAfter(() -> run("send", new JSONObject().put("id", "h1").put("also", also)
                .put("change", new JSONObject().put("location", "header").put("target", "X").put("value", "1")).toString()));
    }

    @Test void anotherEndpointOrAnotherAccountIsNoBaseline() throws Exception {
        String own = GET.replace("41", "52").replace("s3cr3tvalue", "mehmetsid");
        String ownBody = OK.replace("41", "52").replace("ayse", "mehmet").replace("TR330006100519786457841326", "TR660001001745381964185002");
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[]{
                msg(BANK, GET, OK),
                msg(BANK, own.replace("/api/orders/52", "/api/branches"), "HTTP/1.1 200 OK\n\n[{\"branch\":\"Kadikoy\"}]")});
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, own, ownBody));
        when(scans.reportFindingDeduped(any(), any(), any(), any(), any())).thenReturn(true);
        when(verifier.verifyFinding(any(), any(), any(), any(), any())).thenReturn(verdict(true, false));

        // Mehmet reads his own order, made from a message of another endpoint.
        run("send", raw("h2", own.replace("mehmetsid", "<redacted>")));
        assertTrue(run("compare", "{\"left\":\"h2\",\"right\":\"r1\"}").forModel.contains("different endpoints"));
        String why = assertThrows(ChatTool.Refused.class, () -> run("report_finding", String.format(CLAIM, "r1"))).getMessage();
        assertFalse(why.contains("h2"), why);

        // Ayse's order is the same endpoint, but against her response his own data looks foreign.
        run("compare", "{\"left\":\"h1\",\"right\":\"r1\"}");
        Finding f = run("report_finding", String.format(CLAIM, "r1")).findings.get(0);
        assertTrue(f.isForReview());
        assertNotEquals(Finding.OracleVerdict.CONFIRMED, f.getOracleVerdict());
    }

    @Test void replayingAsTheSameAccountIsSaidToProveNothing() throws Exception {
        doAnswer(a -> a.getArgument(0)).when(sessions).applySession(any(byte[].class), any(), anyString());
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, OK));
        assertTrue(run("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}").forModel.contains("DIFFERENT identity"));
    }

    @Test void aModelsObjectionCannotHideAnotherAccountsDataButItIsNeverConfirmedEither() throws Exception {
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, OK));
        when(scans.reportFindingDeduped(any(), any(), any(), any(), any())).thenReturn(true);
        when(verifier.verifyFinding(any(), any(), any(), any(), any())).thenReturn(verdict(false, false));
        run("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}");
        run("compare", "{\"left\":\"h1\",\"right\":\"r1\"}");
        List<Finding> f = run("report_finding", String.format(CLAIM, "r1, h1")).findings;
        assertEquals(1, f.size());
        assertTrue(f.get(0).isForReview());

        // A refusal holds nobody's data: there the objection counts.
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, "HTTP/1.1 403 Forbidden\n\n{\"error\":\"forbidden\"}"));
        run("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}");
        run("compare", "{\"left\":\"h1\",\"right\":\"r2\"}");
        assertTrue(run("report_finding", String.format(CLAIM, "r2")).findings.isEmpty());
    }

    @Test void evidenceGatheredBeforeARestartStillCountsAfterIt() throws Exception {
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, OK));
        when(scans.reportFindingDeduped(any(), any(), any(), any(), any())).thenReturn(true);
        run("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}");
        run("compare", "{\"left\":\"h1\",\"right\":\"r1\"}");
        restart();
        assertEquals(1, run("report_finding", String.format(CLAIM, "r1")).findings.size());
        ChatTool.Result next = run("send", raw("h1", "GET /api/orders/43 HTTP/1.1\nHost: bank.test\nCookie: sid=<redacted>\n\n"));
        assertEquals("r2", next.id, "an id is never given out twice");
        ArgumentCaptor<byte[]> sent = ArgumentCaptor.forClass(byte[].class);
        verify(cb, times(2)).makeHttpRequest(any(IHttpService.class), sent.capture());
        assertTrue(new String(sent.getValue(), StandardCharsets.UTF_8).contains("sid=s3cr3tvalue"));
    }

    @Test void aRestoredTaskIsStillHeldToTheScope() throws Exception {
        run("read", "{\"id\":\"h1\"}");
        restart();
        when(cb.isInScope(any(URL.class))).thenReturn(false); // a new project starts with an empty scope
        assertTrue(refused("send", raw("h1", "GET /a HTTP/1.1\nHost: bank.test\n\n")).contains("scope"));
    }

    // ---- starting with nothing captured

    private static final IHttpService NEW = service("new.test");
    private static final String PAGE = "HTTP/1.1 200 OK\n\n<html>hello</html>";

    /** Burp without any traffic; the scope is whatever was included. */
    private Set<String> emptyBurp() throws Exception {
        final Set<String> scope = new HashSet<>();
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[0]);
        when(cb.isInScope(any(URL.class))).thenAnswer(a -> scope.contains(((URL) a.getArgument(0)).getHost()));
        doAnswer(a -> scope.add(((URL) a.getArgument(0)).getHost())).when(cb).includeInScope(any(URL.class));
        when(helpers.buildHttpRequest(any(URL.class))).thenAnswer(a -> { URL u = a.getArgument(0);
            return b("GET " + u.getFile() + " HTTP/1.1\nHost: " + u.getAuthority() + "\n\n"); });
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenAnswer(a -> msg(a.getArgument(0), GET, PAGE));
        services.seeds = h -> null;
        talk = new Conversation(t -> "", env, 20_000, 5);
        return scope;
    }

    @Test void aTaskCanStartWithNothingCaptured() throws Exception {
        emptyBurp();
        String empty = run("sitemap", "{\"host\":\"new.test\"}").forModel;
        assertTrue(empty.contains("open {\"url\":\"https://new.test/\"}"), empty);
        assertTrue(refused("scan", "{\"kind\":\"crawl\",\"host\":\"new.test\"}").contains("open"));

        ChatTool.Call c = prepare("open", "{\"url\":\"new.test\"}");
        assertEquals(Risk.SCOPE, c.risk(), "a host outside the scope is asked in every mode");
        assertTrue(c.preview().contains("https://new.test/") && c.preview().contains("GET / HTTP/1.1"));
        verify(cb, never()).includeInScope(any(URL.class));
        verify(cb, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));

        ChatTool.Result r = c.run(progress);
        assertEquals("r1", r.id);
        assertTrue(r.forModel.contains("hello"));
        assertEquals("new.test", talk.target());
        String after = run("sitemap", "{}").forModel;
        assertTrue(after.contains("r1") && !after.contains("Fetch it now"), "it must not be sent round in circles: " + after);
        assertEquals(Risk.READ, prepare("open", "{\"url\":\"https://new.test/login\"}").risk());
        assertEquals(Risk.READ, prepare("send", raw("r1", "GET /a HTTP/1.1\nHost: new.test\n\n")).risk(), "the next request can start from it");
        assertEquals(Risk.SCAN, prepare("scan", "{\"kind\":\"crawl\"}").risk());
        run("scan", "{\"kind\":\"javascript\"}");
        verify(ops).analyzeJavaScript(argThat(s -> s.getHttpService().getHost().equals("new.test")), any());
    }

    private Risk scanRisk() throws Exception {
        when(cb.isInScope(any(URL.class))).thenReturn(true);
        return prepare("scan", "{\"kind\":\"crawl\"}").risk();
    }

    @Test void openSendsNothingItShouldNot() throws Exception {
        final Set<String> scope = emptyBurp();
        for (String u : new String[]{"file:///etc/passwd", "https://user:pw@new.test/", "https://new.test/a b", "https://new.test/logout",
                "https://new.test/?t=<redacted>", "http://2130706433/"}) {
            refused("open", new JSONObject().put("url", u).toString());
        }
        // A host the user excluded from the scope stays out although it was "included".
        doNothing().when(cb).includeInScope(any(URL.class));
        refused("open", "{\"url\":\"https://new.test/\"}");
        assertTrue(scope.isEmpty());
        when(limiter.isHostBlocked("new.test")).thenReturn(true);
        refused("open", "{\"url\":\"https://new.test/\"}");
        when(settings.getAgentApprovalSendRequest()).thenReturn(AgentControl.ToolPolicy.OFF);
        assertEquals(AgentControl.ToolPolicy.OFF, env.policy("open"), "switching off sending switches this off too");
    }

    @Test void aRedirectIsToldAndNotFollowed() throws Exception {
        emptyBurp().add("new.test");
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(NEW, GET, "HTTP/1.1 301 Moved\nLocation: https://www.new.test/\n\n"));
        IResponseInfo moved = mock(IResponseInfo.class);
        when(moved.getStatusCode()).thenReturn((short) 301);
        when(moved.getHeaders()).thenReturn(Arrays.asList("HTTP/1.1 301 Moved", "Location: https://www.new.test/"));
        when(helpers.analyzeResponse(any(byte[].class))).thenReturn(moved);
        assertTrue(run("open", "{\"url\":\"https://new.test/\"}").forModel.contains("redirects to https://www.new.test/"));
        verify(cb, times(1)).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test void whatWasBrowsedMeanwhileIsToldWithTheNextMessage() throws Exception {
        emptyBurp();
        talk.setTarget("new.test");
        assertTrue(env.situation(talk).contains("new.test: 0 messages"));
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[]{msg(NEW, GET, PAGE), msg(service("api.new.test"), GET, PAGE),
                msg(NEW, GET, PAGE), msg(service("private-clinic.test"), GET, PAGE)});
        String now = env.situation(talk);
        assertTrue(now.contains("new.test: 2 messages"), now);
        assertTrue(now.contains("api.new.test (1)"), now);
        assertFalse(now.contains("private-clinic"), "an unrelated host is counted, not named: " + now);
        assertTrue(now.contains("1 unrelated"), now);
        assertTrue(run("traffic", "{}").forModel.contains("h3 GET"));
        String map = run("sitemap", "{\"contains\":\"orders\"}").forModel;
        assertTrue(map.contains("Proxy history does") && map.contains("h3 GET"), "an empty site map must not hide what was browsed: " + map);
        assertEquals(Risk.SCAN, scanRisk(), "a check can start from it as well");
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[0]);
        when(cb.getSiteMap(null)).thenReturn(new IHttpRequestResponse[]{msg(NEW, GET, PAGE)});
        assertTrue(run("traffic", "{\"contains\":\"nope\"}").forModel.contains("s1 GET"));
    }

    @Test void hostNamesMatchExactly() {
        assertTrue(BurpChatEnv.hostMatches(BANK, "https://bank.test/x"));
        assertTrue(BurpChatEnv.hostMatches(BANK, "bank.test:443"));
        assertFalse(BurpChatEnv.hostMatches(BANK, "ank.test"));
        assertFalse(BurpChatEnv.hostMatches(BANK, "bank.test.evil.com"));
    }

    @Test void aGuessedPathGetsTheWayToCheckItAndTheListOnlyOnce() throws Exception {
        ChatTool.Result first = run("traffic", "{\"contains\":\"/about/\"}");
        assertTrue(first.fruitless);
        assertTrue(first.forModel.contains("open {\"url\":\"https://bank.test/about/\"}"), first.forModel);
        assertTrue(first.forModel.contains("h1 GET /api/orders/41"), first.forModel);
        ChatTool.Result second = run("traffic", "{\"contains\":\"/faq/\"}");
        assertTrue(second.fruitless);
        assertFalse(second.forModel.contains("h1 GET"), "the same list again: " + second.forModel);
        assertFalse(run("traffic", "{\"contains\":\"orders\"}").fruitless);
    }

    @Test void picturesAndFontsAreCountedNotListed() throws Exception {
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[]{msg(BANK, GET, OK),
                msg(BANK, GET.replace("/api/orders/41", "/img/logo.png"), OK), msg(BANK, GET.replace("/api/orders/41", "/app.js"), OK)});
        String all = run("traffic", "{}").forModel;
        assertTrue(all.contains("/app.js") && all.contains("1 static files left out"), all);
        assertFalse(all.contains("logo.png"), all);
        assertTrue(run("traffic", "{\"contains\":\"logo\"}").forModel.contains("logo.png"), "asked for by name it is found");
    }

    @Test void theApplicationHostAPageLinksToIsNamedButNotRequested() throws Exception {
        emptyBurp().add("bank.test");
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(msg(BANK, GET, "HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
                + "<a href=\"https://app.bank.test/login?next=s3cr3t\">x</a><a href=\"https://elsewhere.test/\">y</a>"));
        String page = run("open", "{\"url\":\"https://bank.test/\"}").forModel;
        String note = page.substring(page.indexOf("other hosts of this site"), page.indexOf("If one of them"));
        assertTrue(note.contains("app.bank.test (https://app.bank.test/login)"), page);
        assertFalse(note.contains("elsewhere") || note.contains("s3cr3t"), note);
        verify(cb, times(1)).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test void aLogLineStaysOneLineWithoutQueryValues() {
        String l = BurpChatEnv.forLog("open ok 5 ms: GET https://bank.test/a?email=ayse@bank.test&x=1\r\n2026-12-27 [x] forged");
        assertFalse(l.contains("\n") || l.contains("\r") || l.contains("ayse"), l);
        assertTrue(l.contains("https://bank.test/a?…"), l);
    }

    @Test void theLogNamesTheAddressButNoSearchTextQueryOrIdentity() throws Exception {
        assertEquals("", prepare("traffic", "{\"contains\":\"ayse@bank.test\",\"in\":\"request\"}").logged());
        assertEquals("", prepare("report_finding", "{\"type\":\"IDOR ayse\"}").logged());
        emptyBurp().add("new.test");
        String opened = prepare("open", "{\"url\":\"https://new.test/a?q=x'ayse\"}").logged();
        assertTrue(opened.startsWith("GET ") && opened.endsWith("new.test/a?…"), opened);
    }

    @Test void aReplayIsLoggedWithoutTheIdentity() throws Exception {
        ChatTool.Call c = prepare("replay_as", "{\"id\":\"h1\",\"identity\":\"mehmet\"}");
        assertTrue(c.title().contains("mehmet"), c.title());
        assertTrue(c.logged().contains("/api/orders/41") && !c.logged().contains("mehmet"), c.logged());
    }

    @Test void theNextMessageTellsWhatTheAgentAlreadyFetched() throws Exception {
        emptyBurp().add("new.test");
        talk.setTarget("new.test");
        assertTrue(env.situation(talk).contains("call open"));
        run("open", "{\"url\":\"https://new.test/orders?token=s3cr3t\"}");
        String now = env.situation(talk);
        assertTrue(now.contains("r1 GET") && now.contains("new.test") && now.contains("/orders -> 200"), now);
        assertFalse(now.contains("call open") || now.contains("s3cr3t"), now);

        talk.setTarget("second.test"); // what was fetched from the first says nothing about this one
        now = env.situation(talk);
        assertTrue(now.contains("call open") && now.contains("r1 GET"), now);
    }
}
