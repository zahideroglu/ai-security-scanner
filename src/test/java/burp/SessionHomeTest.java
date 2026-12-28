package burp;

import burp.MultiSessionTester.Account;
import burp.MultiSessionTester.UserSession;
import burp.authz.LoginProfile;
import burp.authz.LoginStep;
import burp.engine.DetectionStage;
import burp.engine.StageListener;
import burp.engine.StageResult;
import burp.spec.SyntheticHttpRequestResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * A saved account belongs to the site it signs in to. In a real run every login profile was used for whatever
 * target was being scanned, so the accounts of one site were signed in and their sessions sent to another; and the
 * logins went on after Stop.
 */
class SessionHomeTest {

    private final IBurpExtenderCallbacks cb = mock(IBurpExtenderCallbacks.class);
    private final IExtensionHelpers helpers = mock(IExtensionHelpers.class);
    private final PrintWriter sink = new PrintWriter(new StringWriter());
    private final MultiSessionTester sessions = new MultiSessionTester(cb, helpers, null, sink, sink);
    /** "host path" of everything that went out. */
    private final List<String> sent = Collections.synchronizedList(new ArrayList<String>());
    private final Recorder run = new Recorder();
    private Runnable onSend = () -> { };

    private static final class Recorder implements StageListener {
        volatile boolean aborted;
        final List<String> messages = Collections.synchronizedList(new ArrayList<String>());
        @Override public boolean isAborted() { return aborted; }
        @Override public void onStageStart(DetectionStage s) { }
        @Override public void onStageProgress(DetectionStage s, String m) { messages.add(m); }
        @Override public void onStageComplete(DetectionStage s, StageResult r) { }
    }

    private static IHttpService service(final String host) {
        return new IHttpService() {
            @Override public String getHost() { return host; }
            @Override public int getPort() { return 443; }
            @Override public String getProtocol() { return "https"; }
        };
    }

    private static byte[] b(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }

    private static IHttpRequestResponse request(String host) {
        return new SyntheticHttpRequestResponse(b("GET /api/me HTTP/1.1\r\nHost: " + host + "\r\n\r\n"), service(host));
    }

    @BeforeEach void burp() {
        when(helpers.buildHttpService(anyString(), anyInt(), anyBoolean())).thenAnswer(i -> service(i.getArgument(0)));
        when(helpers.buildHttpMessage(anyList(), any(byte[].class))).thenAnswer(i ->
                b(String.join("\r\n", i.<List<String>>getArgument(0)) + "\r\n\r\n"));
        when(helpers.bytesToString(any(byte[].class))).thenAnswer(i -> new String((byte[]) i.getArgument(0), StandardCharsets.ISO_8859_1));
        when(helpers.stringToBytes(anyString())).thenAnswer(i -> b(i.getArgument(0)));
        when(helpers.analyzeRequest(any(IHttpRequestResponse.class))).thenAnswer(i -> {
            IRequestInfo ri = mock(IRequestInfo.class);
            when(ri.getUrl()).thenReturn(new URL("https://" + ((IHttpRequestResponse) i.getArgument(0)).getHttpService().getHost() + "/api/me"));
            return ri;
        });
        when(helpers.analyzeResponse(any(byte[].class))).thenAnswer(i -> {
            byte[] raw = i.getArgument(0);
            IResponseInfo ri = mock(IResponseInfo.class);
            when(ri.getStatusCode()).thenReturn((short) 200);
            when(ri.getBodyOffset()).thenReturn(new String(raw, StandardCharsets.ISO_8859_1).indexOf("\r\n\r\n") + 4);
            when(ri.getHeaders()).thenReturn(Collections.singletonList("HTTP/1.1 200 OK"));
            return ri;
        });
        when(cb.getProxyHistory()).thenReturn(new IHttpRequestResponse[0]);
        when(cb.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenAnswer(i -> {
            IHttpService s = i.getArgument(0);
            sent.add(s.getHost() + " " + new String((byte[]) i.getArgument(1), StandardCharsets.ISO_8859_1).split(" ")[1]);
            onSend.run();
            SyntheticHttpRequestResponse r = new SyntheticHttpRequestResponse((byte[]) i.getArgument(1), s);
            r.setResponse(b("HTTP/1.1 200 OK\r\n\r\n{\"token\":\"tok-" + sent.size() + "-0123456789\"}"));
            return r;
        });
    }

    private static LoginProfile profile(String role, String url) {
        LoginProfile p = new LoginProfile();
        p.roleName = role;
        p.loginUrl = url;
        p.tokenJsonPath = "token";
        return p;
    }

    private ScanManager scans(LoginProfile... profiles) {
        Settings s = spy(Settings.getDefaults());
        doReturn(Arrays.asList(profiles)).when(s).getLoginProfiles();
        return new ScanManager(cb, helpers, mock(AiApiClient.class), null, null, s, sink, sink);
    }

    private UserSession saved(String role, String... homes) {
        String id = sessions.addSession(role, "x", new HashMap<>(Collections.singletonMap("Authorization", "Bearer " + role)),
                null, Arrays.asList(homes));
        for (UserSession s : sessions.getSessions()) if (s.id.equals(id)) return s;
        throw new AssertionError();
    }

    private static List<String> names(List<UserSession> l) {
        List<String> out = new ArrayList<>();
        for (UserSession s : l) out.add(s.roleName);
        Collections.sort(out);
        return out;
    }

    // ------------------------------------------------------------------ what may be sent where

    @Test void aSessionIsSentToItsOwnSiteOnly() {
        UserSession alice = saved("alice", "Bank.test");
        sessions.replayAs(request("bank.test"), alice);
        assertEquals(1, sent.size());

        assertThrows(MultiSessionTester.ForeignSession.class, () -> sessions.replayAs(request("other.test"), alice));
        assertThrows(MultiSessionTester.ForeignSession.class, () -> sessions.applySession(b("GET / HTTP/1.1\r\n\r\n"), alice, "other.test"));
        for (String near : new String[]{"api.bank.test", "test", "bank.test.evil.test", "xbank.test", "", null}) {
            assertFalse(sessions.mayUse(alice, near), "" + near);
        }
        assertEquals(1, sent.size(), "nothing went to the other site");
    }

    @Test void aSessionOfUnknownOriginIsSentNowhere() {
        UserSession s = saved("alice");
        assertThrows(MultiSessionTester.ForeignSession.class, () -> sessions.replayAs(request("bank.test"), s));
        assertTrue(sent.isEmpty());
    }

    @Test void aRequestWithoutCredentialsMayGoAnywhere() {
        UserSession anonymous = new UserSession();
        anonymous.roleName = "anonymous";
        anonymous.authTokens = new HashMap<>();
        sessions.replayAs(request("bank.test"), anonymous);
        assertEquals(1, sent.size());
        anonymous.bodyTokens = Collections.singletonMap("sessionToken", "t");
        assertFalse(sessions.mayUse(anonymous, "bank.test"), "a token in the body is a credential too");
    }

    @Test void aYesCountsForThatAccountAndThatHostOnly() {
        UserSession alice = saved("alice", "login.bank.test"), bob = saved("bob", "login.bank.test");
        for (Account a : sessions.accounts(null, "api.bank.test", false)) if (a.role.equals("alice")) sessions.allow(a, "api.bank.test");

        assertTrue(sessions.mayUse(alice, "API.bank.test"));
        assertFalse(sessions.mayUse(alice, "other.test"));
        assertFalse(sessions.mayUse(bob, "api.bank.test"));
        assertFalse(sessions.mayUse(saved("alice", "elsewhere.test"), "api.bank.test"), "same name, another site's account");
        assertEquals(Collections.singletonList("alice"), names(sessions.sessionsFor("api.bank.test")));
    }

    @Test void theSiteOfALoginIsWhereItSignsIn() {
        assertEquals(Collections.singleton("login.bank.test"), profile("a", " https://Login.Bank.test:8443/in").hosts());
        assertTrue(profile("a", "not an address").hosts().isEmpty());
        LoginProfile chain = profile("a", "https://unused.test/");
        for (String u : new String[]{"https://one.test/a", "https://two.test/b"}) {
            LoginStep s = new LoginStep();
            s.url = u;
            chain.steps.add(s);
        }
        assertEquals(new TreeSet<>(Arrays.asList("one.test", "two.test")), chain.hosts());
    }

    // ------------------------------------------------------------------ signing in

    @Test void onlyTheTargetsOwnAccountsSignIn() {
        saved("mallory", "bank.test");
        List<UserSession> roles = scans(profile("banker", "https://bank.test/login"), profile("shopper", "https://shop.test/login"))
                .prepareIdentities(request("shop.test"), sessions, null, run);

        assertEquals(Collections.singletonList("shop.test /login"), sent);
        assertEquals(Collections.singletonList("shopper"), names(roles));
        String said = String.join("\n", run.messages);
        assertTrue(said.contains(burp.i18n.I18n.t("accounts.skipped", 2, "shop.test")), said);
        assertFalse(said.contains("banker") || said.contains("bank.test"), "this text can reach the model: " + said);
    }

    @Test void afterAYesTheOtherSitesAccountSignsInAtItsOwnSite() {
        LoginProfile p = profile("shopper", "https://login.test/in");
        for (Account a : sessions.accounts(Collections.singletonList(p), "shop.test", false)) sessions.allow(a, "shop.test");
        ScanManager scans = scans(p);
        assertEquals(Collections.singletonList("shopper"), names(scans.prepareIdentities(request("shop.test"), sessions, null, run)));
        assertEquals(Collections.singletonList("login.test /in"), sent);

        scans.prepareIdentities(request("shop.test"), sessions, null, run);
        assertEquals(1, sent.size(), "signed in a moment ago: not again");
    }

    @Test void anotherTargetSignsInWithItsOwnAccountsRightAway() {
        ScanManager scans = scans(profile("banker", "https://bank.test/login"), profile("shopper", "https://shop.test/login"));
        scans.prepareIdentities(request("shop.test"), sessions, null, run);
        scans.prepareIdentities(request("bank.test"), sessions, null, run);
        assertEquals(Arrays.asList("shop.test /login", "bank.test /login"), sent);
    }

    // ------------------------------------------------------------------ Stop

    @Test void stopDuringALoginLeavesTheOtherAccountsAlone() {
        onSend = () -> run.aborted = true;
        ScanManager scans = scans(profile("a", "https://shop.test/a"), profile("b", "https://shop.test/b"), profile("c", "https://shop.test/c"));
        assertTrue(scans.prepareIdentities(request("shop.test"), sessions, null, run).isEmpty());
        assertEquals(1, sent.size());

        onSend = () -> { };
        run.aborted = false;
        scans.prepareIdentities(request("shop.test"), sessions, null, run);
        assertEquals(3, sent.size(), "those that Stop left out sign in on the next run, the first one does not again");
    }

    @Test void stopEndsALoginChainHalfWay() {
        LoginProfile chain = profile("a", "");
        for (String u : new String[]{"https://shop.test/one", "https://shop.test/two"}) {
            LoginStep s = new LoginStep();
            s.url = u;
            chain.steps.add(s);
        }
        onSend = () -> run.aborted = true;
        scans(chain).prepareIdentities(request("shop.test"), sessions, null, run);
        assertEquals(Collections.singletonList("shop.test /one"), sent);
        assertTrue(sessions.getSessions().isEmpty());
    }

    @Test void aStoppedRunSignsNobodyIn() {
        run.aborted = true;
        scans(profile("a", "https://shop.test/a")).prepareIdentities(request("shop.test"), sessions, null, run);
        assertTrue(sent.isEmpty());
    }
}
