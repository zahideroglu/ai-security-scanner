package burp.ai;

import burp.AiApiClient;
import burp.Finding;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IRequestInfo;
import burp.IResponseInfo;
import burp.spec.SyntheticHttpRequestResponse;
import com.sun.net.httpserver.HttpServer;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyDouble;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.*;

/**
 * What enters the verifier prompts: every piece of target text is bounded, decoded with a fixed charset and has
 * credentials masked for every provider — while owner-identity data the judge needs (e-mail, IBAN) stays.
 * Also pins the consensus rule that an unavailable lens is not a vote. Synthetic data only; the only network
 * use is a server this test starts on 127.0.0.1.
 */
class VerifierPromptBoundsTest {

    private static final String FAKE_BEARER = "test-token-not-real";
    private static final String FAKE_SID = "test-session-not-real";
    private static final String FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LW5vdC1yZWFsIn0.c2lnbmF0dXJlLW5vdC1yZWFs";
    private static final String EMAIL = "victim.owner@example.test";
    private static final String IBAN = "TR330006100519786457841326";

    private static final String VERDICT_NO =
            "{\"isValidVulnerability\":false,\"confidence\":0.8,\"reasoning\":\"r\",\"needsManualReview\":false}";
    private static final String VERDICT_YES =
            "{\"isValidVulnerability\":true,\"confidence\":0.9,\"reasoning\":\"r\",\"needsManualReview\":false}";
    private static final String UNUSABLE = "{\"isValidVulnerability\":\"maybe\"}";

    private static JSONObject reply(String content) {
        return new JSONObject().put("choices", new JSONArray().put(
                new JSONObject().put("message", new JSONObject().put("content", content))));
    }

    private static PrintWriter sink() { return new PrintWriter(new StringWriter()); }

    private static IExtensionHelpers helpers(byte[] response) throws Exception {
        IExtensionHelpers h = mock(IExtensionHelpers.class);
        IRequestInfo ri = mock(IRequestInfo.class);
        when(ri.getUrl()).thenReturn(new URL("https://shop.test/api/orders/41?access_token=" + FAKE_BEARER));
        when(ri.getMethod()).thenReturn("GET");
        when(h.analyzeRequest(any(IHttpRequestResponse.class))).thenReturn(ri);
        IResponseInfo resp = mock(IResponseInfo.class);
        when(resp.getStatusCode()).thenReturn((short) 200);
        String s = new String(response, StandardCharsets.ISO_8859_1);
        when(resp.getBodyOffset()).thenReturn(s.indexOf("\r\n\r\n") + 4);
        when(h.analyzeResponse(any(byte[].class))).thenReturn(resp);
        return h;
    }

    private static IHttpRequestResponse exchange(String headers, String body) {
        IHttpService svc = mock(IHttpService.class);
        SyntheticHttpRequestResponse b = new SyntheticHttpRequestResponse(
                "GET /api/orders/41 HTTP/1.1\r\nHost: shop.test\r\n\r\n".getBytes(StandardCharsets.UTF_8), svc);
        b.setResponse(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + headers + "\r\n" + body)
                .getBytes(StandardCharsets.UTF_8));
        return b;
    }

    @SuppressWarnings("unchecked")
    private static List<String> userPrompts(AiApiClient client, int calls) throws Exception {
        ArgumentCaptor<List> cap = ArgumentCaptor.forClass(List.class);
        verify(client, times(calls)).chatCompletion(cap.capture(), anyDouble(), anyInt());
        List<String> out = new ArrayList<>();
        for (List msgs : cap.getAllValues()) {
            for (Object o : msgs) {
                AiApiClient.Message m = (AiApiClient.Message) o;
                if ("user".equals(m.getRole())) out.add(m.getContent());
            }
        }
        return out;
    }

    private static int count(String hay, String needle) {
        int n = 0, i = 0;
        while ((i = hay.indexOf(needle, i)) >= 0) { n++; i += needle.length(); }
        return n;
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) sb.append(c);
        return sb.toString();
    }

    private static String singlePrompt(Finding f, IHttpRequestResponse base, IHttpRequestResponse test, String kb)
            throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply(VERDICT_NO));
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink());
        filter.verifyFinding(f, base, test, null, kb);
        return userPrompts(client, 1).get(0);
    }

    // ------------------------------------------------------------------ bounds (items 3 + 4)

    @Test
    void oversizedEvidenceDescriptionAndKbAreCapped() throws Exception {
        // Marker characters the fixed prompt text never contains, so they can be counted exactly.
        Finding f = new Finding("Broken Access Control", "High", 0.8, repeat('¦', 50000),
                "https://shop.test/api/orders/41", repeat('¤', 50000), "", "");
        f.setHttpResponse(repeat('~', 20000));
        f.setControlResponse(repeat('^', 20000));
        String p = singlePrompt(f, exchange("", repeat('`', 20000)), null, repeat('¬', 50000));

        assertEquals(AIFalsePositiveFilter.EVIDENCE_CHARS, count(p, "¤"));
        assertEquals(1200, AIFalsePositiveFilter.EVIDENCE_CHARS);
        assertEquals(AIFalsePositiveFilter.DESCRIPTION_CHARS, count(p, "¦"));
        assertEquals(600, AIFalsePositiveFilter.DESCRIPTION_CHARS);
        assertEquals(AIFalsePositiveFilter.KB_CONTEXT_CHARS, count(p, "¬"));
        assertEquals(1500, AIFalsePositiveFilter.KB_CONTEXT_CHARS);
        // existing excerpt limits unchanged
        assertEquals(1800, count(p, "~"));
        assertEquals(1200, count(p, "^"));
        assertEquals(1200, count(p, "`"));
        // evidence, description, KB, evidence response, control, baseline: each cut carries the marker
        assertEquals(6, count(p, AIFalsePositiveFilter.TRUNC_MARK));
    }

    @Test
    void shortTextIsNotMarked() throws Exception {
        Finding f = new Finding("Broken Access Control", "High", 0.8, "short description",
                "https://shop.test/api/orders/41", "short evidence", "", "");
        f.setHttpResponse("{\"ok\":true}");
        String p = singlePrompt(f, exchange("", "{\"x\":1}"), null, "short kb");
        assertEquals(0, count(p, AIFalsePositiveFilter.TRUNC_MARK));
        assertTrue(p.contains("short description") && p.contains("short evidence") && p.contains("short kb"));
    }

    @Test
    void baselineAndTestExcerptsAreDecodedAsUtf8AndCutByCharacters() throws Exception {
        Finding f = new Finding("Broken Access Control", "High", 0.8, "d", "https://shop.test/x", "e", "", "");
        // 'ş' is two bytes in UTF-8: a byte cut decoded with the platform charset showed half as many
        // characters (or mojibake), with no marker.
        String p = singlePrompt(f, exchange("", repeat('ş', 5000)), exchange("", repeat('ş', 5000)), null);
        int sh = count(p, "ş");
        assertEquals(1200 + 500, sh, "baseline 1200 chars + test 500 chars, by characters");
        assertFalse(p.contains("�"), "no broken multi-byte sequence");
        assertEquals(2, count(p, AIFalsePositiveFilter.TRUNC_MARK));
    }

    @Test
    void accessControlManipulationTextIsCappedWithoutLosingTheLens() throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply(VERDICT_NO));
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, null, sink(), sink());
        String base = "{\"owner\":\"alice@example.test\",\"orders\":[1,2,3],\"city\":\"Ankara\"}";
        String manip = "{\"owner\":\"bob@example.test\",\"iban\":\"" + IBAN + "\",\"note\":\"completely different\"}";
        filter.judgeAccessControlConsensus("IDOR", repeat('¤', 50000), base, manip, null, null);
        for (String p : userPrompts(client, 3)) {
            assertEquals(AIFalsePositiveFilter.EVIDENCE_CHARS, count(p, "¤"));
            assertTrue(p.contains("VERIFIER LENS: "), "the lens survives the cap");
        }
    }

    // ------------------------------------------------------------------ credentials (item 5)

    private static Finding credentialFinding() {
        String body = "{\"owner\":\"" + EMAIL + "\",\"iban\":\"" + IBAN + "\",\"sessionToken\":\"" + FAKE_BEARER
                + "\",\"jwt\":\"" + FAKE_JWT + "\"}";
        Finding f = new Finding("Broken Access Control", "High", 0.8,
                "Other owner's order returned", "https://shop.test/api/orders/41",
                "GET /api/orders/42 HTTP/1.1\r\nCookie: sid=" + FAKE_SID + "\r\nAuthorization: Bearer " + FAKE_BEARER
                        + "\r\n\r\nowner " + EMAIL, "", "");
        f.setHttpResponse("HTTP/1.1 200 OK\r\nSet-Cookie: sid=" + FAKE_SID + "; HttpOnly\r\n"
                + "Authorization: Bearer " + FAKE_BEARER + "\r\n\r\n" + body);
        f.setControlResponse("{\"error\":\"not found\",\"apiKey\":\"" + FAKE_BEARER + "\"}");
        return f;
    }

    private static void assertNoCredentialsButIdentity(String p) {
        assertFalse(p.contains(FAKE_BEARER), "bearer / token value must not reach the model");
        assertFalse(p.contains(FAKE_SID), "session cookie value must not reach the model");
        assertFalse(p.contains(FAKE_JWT), "JWT must not reach the model");
        assertTrue(p.contains(EMAIL), "owner e-mail stays — the judge needs it");
        assertTrue(p.contains(IBAN), "owner IBAN stays — the judge needs it");
    }

    @Test
    void credentialsAreMaskedBeforeTheyReachAnyClient() throws Exception {
        String baseBody = "{\"owner\":\"" + EMAIL + "\",\"iban\":\"" + IBAN + "\",\"token\":\"" + FAKE_BEARER + "\"}";
        IHttpRequestResponse base = exchange("Set-Cookie: sid=" + FAKE_SID + "\r\n", baseBody);
        IHttpRequestResponse test = exchange("", "Authorization: Bearer " + FAKE_BEARER + "\n" + baseBody);

        String single = singlePrompt(credentialFinding(), base, test, null);
        assertNoCredentialsButIdentity(single);

        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply(VERDICT_NO));
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink());
        filter.verifyConsensus(credentialFinding(), base, null, null);
        for (String p : userPrompts(client, 3)) assertNoCredentialsButIdentity(p);
    }

    @Test
    void accessControlPromptIsMaskedToo() throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply(VERDICT_NO));
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, null, sink(), sink());
        String a = "{\"owner\":\"me@example.test\",\"sessionToken\":\"" + FAKE_BEARER + "\"}";
        String b = "Cookie: sid=" + FAKE_SID + "\n{\"owner\":\"" + EMAIL + "\",\"iban\":\"" + IBAN + "\",\"jwt\":\""
                + FAKE_JWT + "\"}";
        filter.judgeAccessControl("IDOR", "Authorization: Bearer " + FAKE_BEARER, a, b, null, null);
        assertNoCredentialsButIdentity(userPrompts(client, 1).get(0));
    }

    /** A real client configured like the local provider (no client-side masking) against a 127.0.0.1 stand-in. */
    @Test
    void localProviderWireBodyCarriesNoCredentials() throws Exception {
        final List<String> sent = Collections.synchronizedList(new ArrayList<String>());
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", ex -> {
            sent.add(read(ex.getRequestBody()));
            byte[] b = reply(VERDICT_NO).put("usage", new JSONObject().put("prompt_tokens", 1)
                    .put("completion_tokens", 1)).toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        });
        server.start();
        try {
            AiApiClient client = new AiApiClient("http://127.0.0.1:" + server.getAddress().getPort() + "/v1",
                    "", "local-model", 10, false);
            client.applyPreset(null, false); // exactly what rebuildFromSettings does for the local provider
            assertFalse(client.isRedactingSecrets());
            IHttpRequestResponse base = exchange("", "{\"owner\":\"" + EMAIL + "\",\"iban\":\"" + IBAN + "\"}");
            AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink());
            AIFalsePositiveFilter.ValidationResult r = filter.verifyFinding(credentialFinding(), base, null, null);
            assertFalse(r.verificationUnavailable, "the stand-in answered with a usable verdict");
            assertEquals(1, sent.size());
            assertNoCredentialsButIdentity(sent.get(0));
        } finally {
            server.stop(0);
        }
    }

    private static String read(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
        return new String(bo.toByteArray(), StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ consensus: an unavailable lens is not a vote

    private static AIFalsePositiveFilter.ValidationResult consensus(String... replies) throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        JSONObject first = reply(replies[0]);
        JSONObject[] rest = new JSONObject[replies.length - 1];
        for (int i = 1; i < replies.length; i++) rest[i - 1] = reply(replies[i]);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(first, rest);
        IHttpRequestResponse base = exchange("", "{\"owner\":\"x\"}");
        Finding f = new Finding("Broken Access Control", "High", 0.8, "d", "https://shop.test/x", "e", "", "");
        f.setHttpResponse("{\"owner\":\"y\"}");
        return new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink())
                .verifyConsensus(f, base, null, null);
    }

    @Test
    void consensusDoesNotCountAnUnavailableLensEitherWay() throws Exception {
        // two real yes + one unusable reply: the unusable lens neither adds nor blocks — confirmed
        AIFalsePositiveFilter.ValidationResult r = consensus(VERDICT_YES, VERDICT_YES, UNUSABLE);
        assertTrue(r.isValidVulnerability);
        assertFalse(r.verificationUnavailable);

        // one yes + one unusable reply (would have been a second yes under the old default) + one no:
        // not confirmed, and the split is left for manual review (applyVerdict → INCONCLUSIVE, not FP)
        r = consensus(VERDICT_YES, UNUSABLE, VERDICT_NO);
        assertFalse(r.isValidVulnerability);
        assertTrue(r.needsManualReview);
        assertFalse(r.verificationUnavailable);

        // one yes + two unusable: most lenses could not verify → unavailable, not confirmed
        r = consensus(VERDICT_YES, UNUSABLE, UNUSABLE);
        assertFalse(r.isValidVulnerability);
        assertTrue(r.verificationUnavailable);

        // three unusable: unavailable
        r = consensus(UNUSABLE, UNUSABLE, UNUSABLE);
        assertFalse(r.isValidVulnerability);
        assertTrue(r.verificationUnavailable);
    }

    @Test
    void accessControlConsensusDoesNotCountAnUnavailableLensEitherWay() throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply(VERDICT_YES), reply(UNUSABLE), reply(VERDICT_NO));
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, null, sink(), sink());
        // bodies the deterministic gate cannot resolve, so the three lenses run
        String base = "{\"owner\":\"alice@example.test\",\"orders\":[1,2,3],\"city\":\"Ankara\"}";
        String manip = "{\"owner\":\"bob@example.test\",\"iban\":\"" + IBAN + "\",\"note\":\"completely different\"}";
        AIFalsePositiveFilter.ValidationResult r =
                filter.judgeAccessControlConsensus("IDOR", "id 1->2", base, manip, null, null);
        verify(client, times(3)).chatCompletion(anyList(), anyDouble(), anyInt());
        assertFalse(r.isValidVulnerability);
        assertTrue(r.needsManualReview);
        assertFalse(r.verificationUnavailable);
    }
}
