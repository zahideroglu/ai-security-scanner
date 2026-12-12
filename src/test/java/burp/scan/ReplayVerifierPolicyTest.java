package burp.scan;

import burp.Finding;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpService;
import burp.report.ReproStep;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * The reproducibility re-check sends recorded requests a second time, so it must obey the same method rule
 * as the probing that recorded them. These tests only ask one thing: was anything sent?
 */
class ReplayVerifierPolicyTest {

    private static byte[] req(String method) {
        return (method + " /api/orders/42 HTTP/1.1\r\nHost: shop.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    private static Finding bundle(String ownMethod, String attackMethod, String controlMethod) {
        Finding f = new Finding("IDOR", "High", 0.9, "d", "/api/orders/42", "e", "x", "r");
        f.addReproStep(ReproStep.own(req(ownMethod), null, "shop.test", 443, true, "41"));
        f.addReproStep(ReproStep.attack(req(attackMethod), null, "shop.test", 443, true, "id → 42"));
        f.addReproStep(ReproStep.control(req(controlMethod), null, "shop.test", 443, true, "999999"));
        return f;
    }

    private static ReplayVerifier verifier(IBurpExtenderCallbacks callbacks) {
        return new ReplayVerifier(callbacks, mock(IExtensionHelpers.class), null, null, null);
    }

    @Test
    void readOnlyReCheckSendsNothingWhenAnyRecordedRequestIsAWrite() {
        String[][] bundles = {
                {"GET", "POST", "GET"}, {"POST", "GET", "GET"}, {"GET", "GET", "POST"},
                {"GET", "PUT", "GET"}, {"GET", "PATCH", "GET"}, {"GET", "DELETE", "GET"} };
        for (String[] b : bundles) {
            IBurpExtenderCallbacks callbacks = mock(IBurpExtenderCallbacks.class);
            ReplayVerifier.Outcome out = verifier(callbacks).verify(bundle(b[0], b[1], b[2]), false);
            assertEquals(ReplayVerifier.Outcome.UNAVAILABLE, out, String.join(",", b));
            verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
        }
    }

    @Test
    void consentNeverMakesTheReCheckReSendPutPatchOrDelete() {
        for (String m : new String[]{"PUT", "PATCH", "DELETE"}) {
            IBurpExtenderCallbacks callbacks = mock(IBurpExtenderCallbacks.class);
            assertEquals(ReplayVerifier.Outcome.UNAVAILABLE, verifier(callbacks).verify(bundle("GET", m, "GET"), true), m);
            verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
        }
    }

    @Test
    void theOneArgumentFormIsTheReadOnlyOne() {
        IBurpExtenderCallbacks callbacks = mock(IBurpExtenderCallbacks.class);
        assertEquals(ReplayVerifier.Outcome.UNAVAILABLE, verifier(callbacks).verify(bundle("POST", "POST", "POST")));
        verify(callbacks, never()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void aReadBundleIsReSent() {
        IBurpExtenderCallbacks callbacks = mock(IBurpExtenderCallbacks.class);
        verifier(callbacks).verify(bundle("GET", "GET", "GET"), false);
        verify(callbacks, atLeastOnce()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void aPostBundleIsReSentOnlyWithConsent() {
        IBurpExtenderCallbacks callbacks = mock(IBurpExtenderCallbacks.class);
        verifier(callbacks).verify(bundle("POST", "POST", "POST"), true);
        verify(callbacks, atLeastOnce()).makeHttpRequest(any(IHttpService.class), any(byte[].class));
    }

    @Test
    void requestWithoutAMethodIsNeverReSent() {
        assertEquals("", ReplayVerifier.methodOf(null));
        assertEquals("", ReplayVerifier.methodOf(new byte[0]));
        assertEquals("", ReplayVerifier.methodOf("\r\n".getBytes(StandardCharsets.ISO_8859_1)));
        assertEquals("", ReplayVerifier.methodOf("GARBAGE".getBytes(StandardCharsets.ISO_8859_1)));
        assertEquals("GET", ReplayVerifier.methodOf(req("GET")));
        assertFalse(MethodPolicy.idSwapAllowed(ReplayVerifier.methodOf("GARBAGE".getBytes(StandardCharsets.ISO_8859_1)), true));
    }
}
