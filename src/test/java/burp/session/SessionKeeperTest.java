package burp.session;

import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IResponseInfo;
import burp.MultiSessionTester;
import burp.MultiSessionTester.UserSession;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * A stored login belongs to ONE identity. The keeper used to replay the host's single stored login for
 * whichever role looked logged out and put the resulting tokens into that role's session: every role that
 * failed the liveness check became the same account. An access-control comparison between "two users" then
 * compared one user with itself, and reported the match as a finding.
 */
class SessionKeeperTest {

    private static final String HOST = "bank.test";

    private IBurpExtenderCallbacks callbacks;
    private MultiSessionTester mtester;
    private CredentialStore store;
    private SessionKeeper keeper;
    private IHttpRequestResponse sample;

    @BeforeEach
    void setUp() {
        callbacks = mock(IBurpExtenderCallbacks.class);
        IExtensionHelpers helpers = mock(IExtensionHelpers.class);
        mtester = mock(MultiSessionTester.class);
        store = mock(CredentialStore.class);
        sample = mock(IHttpRequestResponse.class);
        when(helpers.analyzeResponse(any(byte[].class))).thenAnswer(inv -> info((byte[]) inv.getArgument(0)));
        when(helpers.buildHttpService(anyString(), anyInt(), anyBoolean())).thenReturn(mock(IHttpService.class));
        // The stored login answers with a fresh token for the account it was captured from.
        IHttpRequestResponse loggedIn = answer("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"token\":\"FRESH-ALICE\"}");
        when(callbacks.makeHttpRequest(any(IHttpService.class), any(byte[].class))).thenReturn(loggedIn);
        keeper = new SessionKeeper(callbacks, helpers, mtester, store, null, null);
    }

    private static IResponseInfo info(byte[] raw) {
        String text = new String(raw, StandardCharsets.ISO_8859_1);
        int split = text.indexOf("\r\n\r\n");
        String[] head = text.substring(0, split).split("\r\n");
        IResponseInfo ri = mock(IResponseInfo.class);
        when(ri.getStatusCode()).thenReturn(Short.parseShort(head[0].split(" ")[1]));
        when(ri.getBodyOffset()).thenReturn(split + 4);
        when(ri.getHeaders()).thenReturn(Arrays.asList(head));
        return ri;
    }

    private static IHttpRequestResponse answer(String raw) {
        IHttpRequestResponse rr = mock(IHttpRequestResponse.class);
        when(rr.getResponse()).thenReturn(raw.getBytes(StandardCharsets.ISO_8859_1));
        return rr;
    }

    private static UserSession session(String role, String bearer) {
        UserSession s = new UserSession();
        s.roleName = role;
        s.homeHosts = java.util.Collections.singleton(HOST);
        s.authTokens = new LinkedHashMap<>();
        s.authTokens.put("Authorization", "Bearer " + bearer);
        return s;
    }

    private static LoginProfile profileFor(String role) {
        LoginProfile p = new LoginProfile();
        p.host = HOST;
        p.roleLabel = role;
        p.loginHost = HOST;
        p.capturedLoginRequest = "POST /login HTTP/1.1\r\nHost: bank.test\r\n\r\n{}".getBytes(StandardCharsets.ISO_8859_1);
        return p;
    }

    /** The reference request is refused for every token except the ones listed. */
    private void onlyTheseTokensWork(String... bearers) {
        when(mtester.replayAs(any(IHttpRequestResponse.class), any(UserSession.class))).thenAnswer(inv -> {
            UserSession s = inv.getArgument(1);
            String auth = s.authTokens.get("Authorization");
            for (String b : bearers) {
                if (("Bearer " + b).equals(auth)) return answer("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}");
            }
            return answer("HTTP/1.1 401 Unauthorized\r\n\r\n{}");
        });
    }

    @Test
    void aLoginStoredForAnotherIdentityNeverReplacesThisIdentitysTokens() {
        when(store.load(HOST)).thenReturn(profileFor("alice"));
        onlyTheseTokensWork("FRESH-ALICE");
        UserSession bob = session("bob", "BOB-OLD");

        assertFalse(keeper.ensureFresh(bob, sample, HOST, () -> false), "bob cannot be refreshed with alice's login");

        assertEquals("Bearer BOB-OLD", bob.authTokens.get("Authorization"), "bob must not become alice");
        verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void twoIdentitiesAreNeverCollapsedIntoOne() {
        when(store.load(HOST)).thenReturn(profileFor("alice"));
        onlyTheseTokensWork("FRESH-ALICE");
        UserSession alice = session("alice", "ALICE-OLD");
        UserSession bob = session("bob", "BOB-OLD");

        keeper.ensureFresh(alice, sample, HOST, () -> false);
        keeper.ensureFresh(bob, sample, HOST, () -> false);

        assertNotEquals(alice.authTokens.get("Authorization"), bob.authTokens.get("Authorization"),
                "two roles carrying the same token are one user compared with itself");
    }

    @Test
    void theIdentityTheLoginBelongsToIsLoggedInAgain() {
        when(store.load(HOST)).thenReturn(profileFor("alice"));
        onlyTheseTokensWork("FRESH-ALICE");
        UserSession alice = session("alice", "ALICE-OLD");

        assertTrue(keeper.ensureFresh(alice, sample, HOST, () -> false));

        assertEquals("Bearer FRESH-ALICE", alice.authTokens.get("Authorization"));
        verify(callbacks, times(1)).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void theIdentityLabelIsMatchedWithoutLocaleOrSpacingSurprises() {
        when(store.load(HOST)).thenReturn(profileFor(" ADMIN "));
        onlyTheseTokensWork("FRESH-ALICE");
        UserSession admin = session("admin", "ADMIN-OLD"); // tr_TR: "ADMIN".toLowerCase() is "admın"

        assertTrue(keeper.ensureFresh(admin, sample, HOST, () -> false));
    }

    @Test
    void aStoredLoginWithoutAnIdentityIsNotUsed() {
        when(store.load(HOST)).thenReturn(profileFor(""));
        onlyTheseTokensWork("FRESH-ALICE");
        UserSession bob = session("bob", "BOB-OLD");

        assertFalse(keeper.ensureFresh(bob, sample, HOST, () -> false));

        assertEquals("Bearer BOB-OLD", bob.authTokens.get("Authorization"));
        verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void aLoginThatDoesNotBringTheSessionBackLeavesItAsItWas() {
        when(store.load(HOST)).thenReturn(profileFor("alice"));
        onlyTheseTokensWork(); // nothing works: the fresh token is refused as well
        UserSession alice = session("alice", "ALICE-OLD");

        assertFalse(keeper.ensureFresh(alice, sample, HOST, () -> false));

        assertEquals("Bearer ALICE-OLD", alice.authTokens.get("Authorization"),
                "a refresh that failed must not leave half-applied tokens behind");
    }

    @Test
    void aLiveSessionIsLeftAlone() {
        onlyTheseTokensWork("BOB-OLD");
        UserSession bob = session("bob", "BOB-OLD");

        assertTrue(keeper.ensureFresh(bob, sample, HOST, () -> false));

        assertEquals("Bearer BOB-OLD", bob.authTokens.get("Authorization"));
        verify(store, never()).load(anyString());
        verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void theStoredLoginOfAnotherSiteIsNotPutIntoASessionThatIsOnlyVisiting() {
        when(store.load(HOST)).thenReturn(profileFor("alice"));
        onlyTheseTokensWork("FRESH-ALICE");
        UserSession alice = session("alice", "ALICE-OLD");
        alice.homeHosts = java.util.Collections.singleton("other.test"); // allowed on bank.test by the user

        assertFalse(keeper.ensureFresh(alice, sample, HOST, () -> false));

        assertEquals("Bearer ALICE-OLD", alice.authTokens.get("Authorization"));
        verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void stopSendsNeitherTheCheckNorTheLogin() {
        when(store.load(HOST)).thenReturn(profileFor("alice"));
        onlyTheseTokensWork("FRESH-ALICE");

        assertFalse(keeper.ensureFresh(session("alice", "ALICE-OLD"), sample, HOST, () -> true));

        verify(mtester, never()).replayAs(any(IHttpRequestResponse.class), any(UserSession.class));
        verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void stopDuringTheCheckMeansNoLogin() {
        when(store.load(HOST)).thenReturn(profileFor("alice"));
        java.util.concurrent.atomic.AtomicBoolean stopped = new java.util.concurrent.atomic.AtomicBoolean();
        when(mtester.replayAs(any(IHttpRequestResponse.class), any(UserSession.class))).thenAnswer(inv -> {
            stopped.set(true);
            return answer("HTTP/1.1 401 Unauthorized\r\n\r\n{}");
        });

        assertFalse(keeper.ensureFresh(session("alice", "ALICE-OLD"), sample, HOST, stopped::get));

        verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }
}
