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
import org.junit.jupiter.api.Test;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * Stop must take effect between requests. The matrix is endpoints × roles; it used to check for Stop only
 * between endpoints, so a row already under way sent the rest of its replays after the user pressed Stop.
 * These tests count one thing: how many replays went out.
 */
class AuthMatrixEngineStopTest {

    private static final int ENDPOINTS = 5;
    private static final int ROLES = 2; // + the synthetic anonymous role = 3 replays per endpoint

    /** A listener whose Stop flips itself on after a given number of replays. */
    private static final class Stoppable implements StageListener {
        volatile boolean aborted;
        @Override public boolean isAborted() { return aborted; }
        @Override public void onStageStart(DetectionStage stage) { }
        @Override public void onStageProgress(DetectionStage stage, String message) { }
        @Override public void onStageComplete(DetectionStage stage, StageResult result) { }
    }

    private static List<IHttpRequestResponse> endpoints(IExtensionHelpers helpers) throws Exception {
        List<IHttpRequestResponse> out = new ArrayList<>();
        for (int i = 0; i < ENDPOINTS; i++) {
            IHttpRequestResponse ep = mock(IHttpRequestResponse.class);
            IRequestInfo ri = mock(IRequestInfo.class);
            when(ri.getMethod()).thenReturn("GET");
            when(ri.getUrl()).thenReturn(new URL("https://shop.test/api/orders/" + (40 + i)));
            when(ri.getParameters()).thenReturn(Collections.<IParameter>emptyList());
            when(helpers.analyzeRequest(ep)).thenReturn(ri);
            out.add(ep);
        }
        return out;
    }

    private static List<UserSession> roles() {
        List<UserSession> out = new ArrayList<>();
        for (int i = 0; i < ROLES; i++) {
            UserSession s = new UserSession();
            s.roleName = "user" + i;
            s.authTokens = new HashMap<>();
            out.add(s);
        }
        return out;
    }

    /** Runs the matrix with one worker; Stop is pressed after {@code stopAfter} replays (-1 = never). */
    private static int replaysSent(final int stopAfter, boolean stoppedBeforeStart) throws Exception {
        IExtensionHelpers helpers = mock(IExtensionHelpers.class);
        MultiSessionTester mtester = mock(MultiSessionTester.class);
        final Stoppable listener = new Stoppable();
        listener.aborted = stoppedBeforeStart;
        final AtomicInteger sent = new AtomicInteger();
        // A plain 200 answer. (No answer at all would trip the per-host WAF breaker after a few replays and
        // the engine would stop sending for that reason instead of the one under test.)
        final byte[] ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
                .getBytes(StandardCharsets.ISO_8859_1);
        IResponseInfo info = mock(IResponseInfo.class);
        when(info.getStatusCode()).thenReturn((short) 200);
        when(info.getBodyOffset()).thenReturn(ok.length - "{\"ok\":true}".length());
        when(info.getHeaders()).thenReturn(Arrays.asList("HTTP/1.1 200 OK", "Content-Type: application/json"));
        when(helpers.analyzeResponse(any(byte[].class))).thenReturn(info);
        final IHttpRequestResponse answered = mock(IHttpRequestResponse.class);
        when(answered.getResponse()).thenReturn(ok);
        when(mtester.replayAs(any(IHttpRequestResponse.class), any(UserSession.class))).thenAnswer(inv -> {
            if (sent.incrementAndGet() == stopAfter) listener.aborted = true;
            return answered;
        });
        AuthMatrixEngine engine = new AuthMatrixEngine(mock(IBurpExtenderCallbacks.class), helpers, mtester,
                new SharedRateLimiter(6000, 1000), 1, null, null);
        AuthMatrix matrix = engine.run(endpoints(helpers), roles(), false, listener);
        assertNotNull(matrix);
        for (AuthMatrix.Row row : matrix.rows) {
            assertEquals(ROLES + 1, row.byRole.size(), "a row cut short by Stop must not reach the oracle");
        }
        return sent.get();
    }

    @Test
    void withoutStopEveryEndpointIsReplayedUnderEveryRole() throws Exception {
        assertEquals(ENDPOINTS * (ROLES + 1), replaysSent(-1, false));
    }

    @Test
    void stopInTheMiddleOfARowSendsNothingMore() throws Exception {
        // Stop lands on the first replay of the second endpoint: the two replays left in that row, and the
        // three endpoints queued behind it, must not go out.
        assertEquals(4, replaysSent(4, false));
    }

    @Test
    void stopOnTheFirstReplayLeavesTheRestUnsent() throws Exception {
        assertEquals(1, replaysSent(1, false));
    }

    @Test
    void aRunThatIsAlreadyStoppedSendsNothing() throws Exception {
        assertEquals(0, replaysSent(-1, true));
    }
}
