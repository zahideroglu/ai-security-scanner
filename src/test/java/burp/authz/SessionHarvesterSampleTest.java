package burp.authz;

import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IRequestInfo;
import burp.MultiSessionTester;
import burp.MultiSessionTester.UserSession;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URL;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * The request replayed to see whether a harvested session still works. It was simply the first request seen
 * for the identity (a GET preferred): when that was the user's logout, "validating" the session ended it.
 */
class SessionHarvesterSampleTest {

    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;
    private SessionHarvester harvester;

    @BeforeEach
    void setUp() {
        callbacks = mock(IBurpExtenderCallbacks.class);
        helpers = mock(IExtensionHelpers.class);
        harvester = new SessionHarvester(callbacks, helpers, null);
    }

    private IHttpRequestResponse seen(String method, String path, String bearer) throws Exception {
        IHttpRequestResponse h = mock(IHttpRequestResponse.class);
        when(h.getRequest()).thenReturn(new byte[] {1});
        IRequestInfo ri = mock(IRequestInfo.class);
        when(ri.getMethod()).thenReturn(method);
        when(ri.getUrl()).thenReturn(new URL("https://bank.test" + path));
        when(ri.getHeaders()).thenReturn(Arrays.asList(method + " " + path + " HTTP/1.1", "Host: bank.test",
                "Authorization: Bearer " + bearer));
        when(helpers.analyzeRequest(h)).thenReturn(ri);
        return h;
    }

    private SessionHarvester.DiscoveredRole only(IHttpRequestResponse... history) {
        when(callbacks.getProxyHistory()).thenReturn(history);
        List<SessionHarvester.DiscoveredRole> roles = harvester.harvest("bank.test");
        assertEquals(1, roles.size());
        return roles.get(0);
    }

    @Test
    void aLogoutIsNotTheSampleWhenTheIdentityMadeAnyOtherRequest() throws Exception {
        IHttpRequestResponse logout = seen("GET", "/api/auth/logout", "ALICE");
        IHttpRequestResponse me = seen("GET", "/api/me", "ALICE");

        SessionHarvester.DiscoveredRole alice = only(logout, me);

        assertSame(me, alice.sample, "replaying the logout would end the session being validated");
    }

    @Test
    void aReadIsPreferredToAWriteAndAWriteToALogout() throws Exception {
        IHttpRequestResponse logout = seen("GET", "/api/auth/logout", "ALICE");
        IHttpRequestResponse transfer = seen("POST", "/api/transfers", "ALICE");
        IHttpRequestResponse me = seen("GET", "/api/me", "ALICE");

        assertSame(transfer, only(logout, transfer).sample);
        assertSame(me, only(logout, transfer, me).sample);
        assertSame(me, only(me, transfer, logout).sample);
    }

    @Test
    void anIdentitySeenOnlyLoggingOutIsNeverReplayed() throws Exception {
        IHttpRequestResponse logout = seen("GET", "/api/auth/logout", "ALICE");
        MultiSessionTester mtester = mock(MultiSessionTester.class);

        SessionHarvester.DiscoveredRole alice = only(logout);

        assertEquals(SessionHarvester.Validity.UNKNOWN, harvester.checkValidity(alice, mtester));
        verify(mtester, never()).replayAs(any(IHttpRequestResponse.class), any(UserSession.class));
    }

    @Test
    void theSessionCarriesTheRequestItWasValidatedWith() throws Exception {
        IHttpRequestResponse transfer = seen("POST", "/api/transfers", "ALICE");
        IHttpRequestResponse me = seen("GET", "/api/me", "ALICE");

        SessionHarvester.DiscoveredRole alice = only(transfer, me);

        assertSame(me, alice.session.sample, "the matrix checks a role with that role's own request");
    }
}
