package burp.authz;

import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IParameter;
import burp.IRequestInfo;
import burp.IResponseInfo;
import burp.MultiSessionTester;
import burp.MultiSessionTester.UserSession;
import burp.engine.DetectionStage;
import burp.engine.SharedRateLimiter;
import burp.engine.StageListener;
import burp.engine.StageResult;
import burp.session.SessionKeeper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.*;

/**
 * Which request decides whether a role is still logged in. It used to be the first endpoint of the run,
 * whatever that was: with a login route first (answering 404 to a GET) every valid session was reported as
 * logged out, and a re-login was attempted for each of them.
 */
class AuthMatrixEngineFreshnessTest {

    private static final byte[] OK = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
            .getBytes(StandardCharsets.ISO_8859_1);
    private static final byte[] NOT_FOUND = "HTTP/1.1 404 Not Found\r\n\r\n{}".getBytes(StandardCharsets.ISO_8859_1);

    private IExtensionHelpers helpers;
    private MultiSessionTester mtester;
    private SessionKeeper keeper;
    private Recording listener;

    private static final class Recording implements StageListener {
        final List<String> messages = Collections.synchronizedList(new ArrayList<String>());
        volatile boolean aborted;
        @Override public boolean isAborted() { return aborted; }
        @Override public void onStageStart(DetectionStage stage) { }
        @Override public void onStageProgress(DetectionStage stage, String message) { messages.add(message); }
        @Override public void onStageComplete(DetectionStage stage, StageResult result) { }
    }

    @BeforeEach
    void setUp() {
        helpers = mock(IExtensionHelpers.class);
        mtester = mock(MultiSessionTester.class);
        keeper = mock(SessionKeeper.class);
        listener = new Recording();
        when(helpers.analyzeResponse(any(byte[].class))).thenAnswer(inv -> info((byte[]) inv.getArgument(0)));
        IHttpRequestResponse answered = mock(IHttpRequestResponse.class);
        when(answered.getResponse()).thenReturn(OK);
        when(mtester.replayAs(any(IHttpRequestResponse.class), any(UserSession.class))).thenReturn(answered);
        when(keeper.ensureFresh(any(UserSession.class), any(IHttpRequestResponse.class), any(), any())).thenReturn(true);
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

    /** A request as it sits in the proxy history, with the answer it got there. */
    private IHttpRequestResponse seen(String method, String path, byte[] answer) throws Exception {
        IHttpRequestResponse ep = mock(IHttpRequestResponse.class);
        IRequestInfo ri = mock(IRequestInfo.class);
        when(ri.getMethod()).thenReturn(method);
        when(ri.getUrl()).thenReturn(new URL("https://bank.test" + path));
        when(ri.getParameters()).thenReturn(Collections.<IParameter>emptyList());
        when(helpers.analyzeRequest(ep)).thenReturn(ri);
        when(ep.getResponse()).thenReturn(answer);
        return ep;
    }

    private static UserSession role(String name, IHttpRequestResponse ownRequest) {
        UserSession s = new UserSession();
        s.roleName = name;
        s.authTokens = new HashMap<>();
        s.sample = ownRequest;
        return s;
    }

    private AuthMatrix run(List<IHttpRequestResponse> targets, UserSession... roles) {
        AuthMatrixEngine engine = new AuthMatrixEngine(mock(IBurpExtenderCallbacks.class), helpers, mtester,
                new SharedRateLimiter(6000, 1000), 1, null, null);
        engine.setSessionKeeper(keeper);
        return engine.run(targets, Arrays.asList(roles), false, listener);
    }

    @Test
    void eachRoleIsCheckedWithARequestThatRoleWasSeenMaking() throws Exception {
        IHttpRequestResponse login = seen("GET", "/api/auth/login", NOT_FOUND);
        IHttpRequestResponse me = seen("GET", "/api/me", OK);
        IHttpRequestResponse aliceOwn = seen("GET", "/api/accounts/5001", OK);
        IHttpRequestResponse bobOwn = seen("GET", "/api/accounts/6001", OK);
        UserSession alice = role("alice", aliceOwn);
        UserSession bob = role("bob", bobOwn);

        run(Arrays.asList(login, me), alice, bob);

        verify(keeper).ensureFresh(same(alice), same(aliceOwn), eq("bank.test"), any());
        verify(keeper).ensureFresh(same(bob), same(bobOwn), eq("bank.test"), any());
        verify(keeper, never()).ensureFresh(any(UserSession.class), same(login), any(), any());
    }

    @Test
    void withoutARequestOfItsOwnARoleIsNeverCheckedAgainstALoginRoute() throws Exception {
        IHttpRequestResponse login = seen("GET", "/api/auth/login", NOT_FOUND);
        IHttpRequestResponse someonesAccount = seen("GET", "/api/accounts/5001", OK);
        IHttpRequestResponse me = seen("GET", "/api/me", OK);
        UserSession manual = role("customer", null);

        run(Arrays.asList(login, someonesAccount, me), manual);

        // /api/me: a read that answered in the history, belongs to no single object and is not a login route.
        verify(keeper).ensureFresh(same(manual), same(me), eq("bank.test"), any());
        verify(keeper, times(1)).ensureFresh(any(UserSession.class), any(IHttpRequestResponse.class), any(), any());
    }

    @Test
    void aWriteIsNeverReplayedJustToSeeWhetherARoleIsLoggedIn() throws Exception {
        IHttpRequestResponse transfer = seen("POST", "/api/transfers", OK);
        IHttpRequestResponse me = seen("GET", "/api/me", OK);
        UserSession alice = role("alice", transfer);

        run(Arrays.asList(me), alice);

        verify(keeper, never()).ensureFresh(any(UserSession.class), same(transfer), any(), any());
        verify(keeper).ensureFresh(same(alice), same(me), eq("bank.test"), any());
    }

    @Test
    void whenNoRequestCanTellNoClaimIsMadeAboutTheSession() throws Exception {
        IHttpRequestResponse login = seen("GET", "/api/auth/login", NOT_FOUND);
        IHttpRequestResponse someonesAccount = seen("GET", "/api/accounts/5001", OK);
        IHttpRequestResponse adminOnly = seen("GET", "/api/admin/audit", OK);
        UserSession manual = role("customer", null);

        AuthMatrix matrix = run(Arrays.asList(login, someonesAccount, adminOnly), manual);

        verify(keeper, never()).ensureFresh(any(UserSession.class), any(IHttpRequestResponse.class), any(), any());
        for (String m : listener.messages) {
            assertFalse(m.contains("düşmüş"), "a session nobody could check must not be reported as logged out: " + m);
        }
        assertEquals(3, matrix.rows.size(), "the matrix itself still runs");
    }

    @Test
    void aRoleThatReallyIsLoggedOutIsStillReported() throws Exception {
        IHttpRequestResponse me = seen("GET", "/api/me", OK);
        IHttpRequestResponse aliceOwn = seen("GET", "/api/accounts/5001", OK);
        UserSession alice = role("alice", aliceOwn);
        when(keeper.ensureFresh(same(alice), same(aliceOwn), any(), any())).thenReturn(false);

        run(Arrays.asList(me), alice);

        boolean warned = false;
        for (String m : listener.messages) warned |= m.contains("'alice'") && m.contains("düşmüş");
        assertTrue(warned, "a dead session makes every cell of that role unreliable — the user must be told");
    }

    /** Seen in a real run: after Stop the remaining roles were still checked, one request with credentials each. */
    @Test
    void stopDuringTheChecksLeavesTheOtherRolesUnchecked() throws Exception {
        IHttpRequestResponse me = seen("GET", "/api/me", OK);
        when(keeper.ensureFresh(any(UserSession.class), any(IHttpRequestResponse.class), any(), any())).thenAnswer(inv -> {
            listener.aborted = true;
            return false;
        });

        run(Arrays.asList(me), role("alice", null), role("bob", null), role("carol", null));

        verify(keeper, times(1)).ensureFresh(any(UserSession.class), any(IHttpRequestResponse.class), any(), any());
        verify(mtester, never()).replayAs(any(IHttpRequestResponse.class), any(UserSession.class));
        for (String m : listener.messages) assertFalse(m.contains("düşmüş"), "stopped is not logged out: " + m);
    }

    @Test
    void aStoppedRunChecksNobody() throws Exception {
        listener.aborted = true;
        run(Arrays.asList(seen("GET", "/api/me", OK)), role("alice", null));
        verify(keeper, never()).ensureFresh(any(UserSession.class), any(IHttpRequestResponse.class), any(), any());
    }
}
