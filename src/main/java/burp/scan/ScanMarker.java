package burp.scan;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;

/**
 * Tags AppSecHunter's own outgoing scan requests with an identifying header so the target's defenders
 * (blue team / WAF / SOC) can tell authorized test traffic apart from a real attack — the responsible-
 * testing counterpart to attacker tooling that hides. A header rather than a User-Agent rewrite, so the
 * request's behaviour is untouched; switchable in Settings.
 *
 * <p>Only requests THIS extension sends are tagged. Tagging happens in {@link TaggingCallbacks}, a thin
 * wrapper around the Burp callbacks object that every component of this extension is handed, so it sees
 * exactly our {@code makeHttpRequest} calls and nothing else. (It used to run in the HTTP listener for
 * every {@code TOOL_EXTENDER} request, which also tagged the traffic of other loaded extensions.)
 * AI-provider calls go over a separate java.net client and are never touched.
 *
 * @author Zahid Eroglu
 */
public final class ScanMarker {

    private ScanMarker() {}

    /** Stable per-Burp-session id, so all requests from one run share one correlatable value. */
    private static final String SESSION_ID = UUID.randomUUID().toString().substring(0, 8);

    private static final String PRODUCT = "AppSecHunter";

    /** The header value sent on every tagged request. */
    public static String markerValue() {
        return PRODUCT + " authorized-scan; id=" + SESSION_ID;
    }

    /**
     * Return {@code request} with {@code headerName: <marker>} appended to its header block. Idempotent
     * (a request that already carries the header is returned as-is) and total: a null, empty or malformed
     * request is returned unchanged — a marker must never break a request. Pure byte-level; the body and
     * every existing header are preserved exactly.
     */
    public static byte[] tagBytes(byte[] request, String headerName) {
        if (request == null || request.length == 0 || headerName == null || headerName.trim().isEmpty()) {
            return request;
        }
        try {
            int headEnd = indexOf(request, new byte[]{'\r', '\n', '\r', '\n'});
            String eol = "\r\n";
            int sepLen = 4;
            if (headEnd < 0) {
                headEnd = indexOf(request, new byte[]{'\n', '\n'});
                eol = "\n";
                sepLen = 2;
            }
            if (headEnd < 0) return request; // no header/body separator → not a request we understand

            String head = new String(request, 0, headEnd, StandardCharsets.ISO_8859_1);
            String wanted = headerName.trim().toLowerCase(Locale.ROOT) + ":";
            for (String line : head.split("\r?\n")) {
                if (line.toLowerCase(Locale.ROOT).startsWith(wanted)) return request; // already tagged
            }

            byte[] extra = (eol + headerName.trim() + ": " + markerValue()).getBytes(StandardCharsets.ISO_8859_1);
            byte[] out = new byte[request.length + extra.length];
            System.arraycopy(request, 0, out, 0, headEnd);
            System.arraycopy(extra, 0, out, headEnd, extra.length);
            System.arraycopy(request, headEnd, out, headEnd + extra.length, request.length - headEnd);
            return out; // head + new header line + the original separator and body, untouched
        } catch (Exception e) {
            return request;
        }
    }

    private static int indexOf(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i <= hay.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }
}
