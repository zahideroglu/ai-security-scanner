package burp.scan;

import burp.IBurpExtenderCallbacks;
import burp.IHttpService;
import burp.Settings;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class ScanMarkerTest {

    private static byte[] b(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }
    private static String s(byte[] b) { return new String(b, StandardCharsets.ISO_8859_1); }

    @Test
    void addsHeaderAndKeepsBodyIntact() {
        String req = "POST /api/x HTTP/1.1\r\nHost: t.example\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        String out = s(ScanMarker.tagBytes(b(req), "X-AppSecHunter-Scan"));
        assertTrue(out.startsWith("POST /api/x HTTP/1.1\r\nHost: t.example\r\nContent-Length: 7\r\n"
                + "X-AppSecHunter-Scan: " + ScanMarker.markerValue() + "\r\n\r\n"), out);
        assertTrue(out.endsWith("\r\n\r\n{\"a\":1}"), "body untouched");
    }

    @Test
    void isIdempotent() {
        byte[] once = ScanMarker.tagBytes(b("GET / HTTP/1.1\r\nHost: t.example\r\n\r\n"), "X-AppSecHunter-Scan");
        byte[] twice = ScanMarker.tagBytes(once, "x-appsechunter-scan");
        assertArrayEquals(once, twice);
    }

    @Test
    void malformedOrEmptyInputIsReturnedUnchanged() {
        assertNull(ScanMarker.tagBytes(null, "X-A"));
        byte[] noSeparator = b("GET / HTTP/1.1");
        assertSame(noSeparator, ScanMarker.tagBytes(noSeparator, "X-A"));
        byte[] ok = b("GET / HTTP/1.1\r\n\r\n");
        assertSame(ok, ScanMarker.tagBytes(ok, " "));
    }

    @Test
    void wrapperTagsOnlyOurMakeHttpRequestCalls() {
        IBurpExtenderCallbacks real = mock(IBurpExtenderCallbacks.class);
        Settings settings = Settings.getDefaults();
        IBurpExtenderCallbacks wrapped = TaggingCallbacks.wrap(real, () -> settings);
        IHttpService svc = mock(IHttpService.class);

        wrapped.makeHttpRequest(svc, b("GET /a HTTP/1.1\r\nHost: t.example\r\n\r\n"));

        ArgumentCaptor<byte[]> sent = ArgumentCaptor.forClass(byte[].class);
        verify(real).makeHttpRequest(any(IHttpService.class), sent.capture());
        assertTrue(s(sent.getValue()).contains("\r\n" + settings.getScanMarkerHeader() + ": "), s(sent.getValue()));

        // every other callback is forwarded untouched
        wrapped.issueAlert("hello");
        verify(real).issueAlert("hello");
    }

    @Test
    void wrapperLeavesRequestsAloneWhenMarkerIsDisabled() {
        IBurpExtenderCallbacks real = mock(IBurpExtenderCallbacks.class);
        Settings settings = Settings.getDefaults();
        settings.setScanMarkerEnabled(false);
        IBurpExtenderCallbacks wrapped = TaggingCallbacks.wrap(real, () -> settings);
        byte[] req = b("GET /a HTTP/1.1\r\nHost: t.example\r\n\r\n");

        wrapped.makeHttpRequest(mock(IHttpService.class), req);

        verify(real).makeHttpRequest(any(IHttpService.class), same(req));
    }
}
