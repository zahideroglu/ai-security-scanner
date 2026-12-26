package burp.ai;

import burp.AiApiClient;
import burp.Finding;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IRequestInfo;
import burp.IResponseInfo;
import burp.llm.ProviderPreset;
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
 * What the verifier shows the model. The single judge ({@code verifyFinding}) and the multi-lens consensus judge
 * ({@code verifyConsensus}) must show the same evidence: what the test received (the finding's own response),
 * the baseline once, and the control when there is one — through the same limits. Synthetic data only; the
 * only network use is a server this test starts on 127.0.0.1.
 */
class VerifierPromptTest {

    private static final String TEST_BODY = "{\"owner\":\"mallory-test-marker\",\"note\":\"what the test received\"}";
    private static final String BASE_BODY = "{\"owner\":\"alice-baseline-marker\"}";
    private static final String CONTROL_BODY = "{\"error\":\"control-marker-not-found\"}";
    private static final String FAKE_TOKEN = "test-token-not-real";

    private static final String VERDICT_NO =
            "{\"isValidVulnerability\":false,\"confidence\":0.8,\"reasoning\":\"r\",\"needsManualReview\":false}";

    private static JSONObject reply(String content) {
        return new JSONObject().put("choices", new JSONArray().put(
                new JSONObject().put("message", new JSONObject().put("content", content))));
    }

    private static IExtensionHelpers helpers(byte[] baseResponse) throws Exception {
        IExtensionHelpers h = mock(IExtensionHelpers.class);
        IRequestInfo ri = mock(IRequestInfo.class);
        when(ri.getUrl()).thenReturn(new URL("https://shop.test/api/orders/41"));
        when(ri.getMethod()).thenReturn("GET");
        when(h.analyzeRequest(any(IHttpRequestResponse.class))).thenReturn(ri);
        IResponseInfo resp = mock(IResponseInfo.class);
        when(resp.getStatusCode()).thenReturn((short) 200);
        String s = new String(baseResponse, StandardCharsets.ISO_8859_1);
        when(resp.getBodyOffset()).thenReturn(s.indexOf("\r\n\r\n") + 4);
        when(h.analyzeResponse(any(byte[].class))).thenReturn(resp);
        return h;
    }

    private static IHttpRequestResponse baseline(String body) {
        IHttpService svc = mock(IHttpService.class);
        SyntheticHttpRequestResponse b = new SyntheticHttpRequestResponse(
                "GET /api/orders/41 HTTP/1.1\r\nHost: shop.test\r\n\r\n".getBytes(StandardCharsets.UTF_8), svc);
        b.setResponse(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body)
                .getBytes(StandardCharsets.UTF_8));
        return b;
    }

    private static Finding finding(String testResponse, String control) {
        Finding f = new Finding("Broken Access Control", "High", 0.8, "desc", "https://shop.test/api/orders/41",
                "ev", "", "");
        f.setHttpResponse(testResponse);
        if (control != null) f.setControlResponse(control);
        return f;
    }

    private static PrintWriter sink() { return new PrintWriter(new StringWriter()); }

    /** Every user prompt handed to the (stubbed) client, in call order. */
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

    private static List<String> consensusPrompts(Finding f, IHttpRequestResponse base) throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply(VERDICT_NO));
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink());
        filter.verifyConsensus(f, base, null, null);
        return userPrompts(client, 3);
    }

    private static String singlePrompt(Finding f, IHttpRequestResponse base) throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply(VERDICT_NO));
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink());
        filter.verifyFinding(f, base, null, null);
        return userPrompts(client, 1).get(0);
    }

    // ------------------------------------------------------------------ what the consensus judge sees

    @Test
    void consensusJudgeIsShownWhatTheTestReceived() throws Exception {
        for (String p : consensusPrompts(finding(TEST_BODY, null), baseline(BASE_BODY))) {
            assertTrue(p.contains("mallory-test-marker"), "the test response must be in the prompt");
        }
    }

    @Test
    void consensusJudgeSeesTheBaselineOnceAndNotDisguisedAsTheTest() throws Exception {
        for (String p : consensusPrompts(finding(TEST_BODY, null), baseline(BASE_BODY))) {
            assertEquals(1, count(p, "alice-baseline-marker"), "baseline shown exactly once");
            assertFalse(p.contains("=== TEST REQUEST"), "the baseline must not be presented as the test exchange");
            assertFalse(p.contains("Response Length Diff: 0 bytes"), "no fabricated zero difference");
        }
    }

    @Test
    void consensusJudgeSeesTheControlWhenThereIsOne() throws Exception {
        for (String p : consensusPrompts(finding(TEST_BODY, CONTROL_BODY), baseline(BASE_BODY))) {
            assertTrue(p.contains("control-marker-not-found"));
        }
        for (String p : consensusPrompts(finding(TEST_BODY, null), baseline(BASE_BODY))) {
            assertFalse(p.contains("NEGATIVE-CONTROL RESPONSE"));
        }
    }

    @Test
    void consensusAndSingleJudgeBuildTheSameEvidencePrompt() throws Exception {
        Finding f = finding(TEST_BODY, CONTROL_BODY);
        IHttpRequestResponse base = baseline(BASE_BODY);
        String single = singlePrompt(f, base);
        for (String p : consensusPrompts(f, base)) assertEquals(single, p);
    }

    @Test
    void limitsStillHoldForOversizedBodies() throws Exception {
        // Marker characters that the fixed prompt text never contains, so they can be counted exactly.
        Finding f = finding(repeat('~', 20000), repeat('^', 20000));
        String single = singlePrompt(f, baseline(repeat('`', 20000)));
        assertEquals(1800, count(single, "~"));
        for (String p : consensusPrompts(f, baseline(repeat('`', 20000)))) {
            assertEquals(1800, count(p, "~"), "evidence response capped at 1800 chars");
            assertTrue(p.contains("…[truncated]"));
            assertEquals(1200, count(p, "^"), "control capped at 1200 chars");
            assertEquals(1200, count(p, "`"), "baseline excerpt capped at 1200 bytes, shown once");
            assertEquals(single.length(), p.length());
        }
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) sb.append(c);
        return sb.toString();
    }

    @Test
    void anUnparseableReplyNeverBecomesAConfirmation() throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply("I am not sure, see {\"error\":\"denied\"}"));
        IHttpRequestResponse base = baseline(BASE_BODY);
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink());
        AIFalsePositiveFilter.ValidationResult r = filter.verifyConsensus(finding(TEST_BODY, null), base, null, null);
        assertFalse(r.isValidVulnerability);
        assertTrue(r.verificationUnavailable);
    }

    @Test
    void everyJudgeCallAsksForARepeatableAnswer() throws Exception {
        AiApiClient client = mock(AiApiClient.class);
        when(client.chatCompletion(anyList(), anyDouble(), anyInt())).thenReturn(reply("{\"isValidVulnerability\":false,\"confidence\":0.9}"));
        IHttpRequestResponse base = baseline(BASE_BODY);
        AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(base.getResponse()), sink(), sink());
        filter.verifyFinding(finding(TEST_BODY, null), base, null, null);
        filter.verifyConsensus(finding(TEST_BODY, null), base, null, null);

        // one single-judge call + three lenses, all at temperature 0; none through the sampling default
        verify(client, times(4)).chatCompletion(anyList(), org.mockito.ArgumentMatchers.eq(0.0), anyInt());
        verify(client, never()).chatCompletion(anyList());
    }

    // ------------------------------------------------------------------ redaction on the way out

    /**
     * The verifier itself does not redact; the client masks secrets before a hosted provider gets the prompt.
     * Both judges must go through that same step: run both against a 127.0.0.1 stand-in for a hosted provider
     * with redaction on and check what actually left.
     */
    @Test
    void bothJudgesAreRedactedTheSameWayBeforeTheyLeave() throws Exception {
        final List<String> sent = Collections.synchronizedList(new ArrayList<String>());
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/messages", ex -> {
            String body = read(ex.getRequestBody());
            sent.add(body);
            JSONObject resp = new JSONObject()
                    .put("id", "msg_1").put("model", "m").put("stop_reason", "end_turn")
                    .put("content", new JSONArray().put(new JSONObject().put("type", "text").put("text", VERDICT_NO)))
                    .put("usage", new JSONObject().put("input_tokens", 1).put("output_tokens", 1));
            byte[] b = resp.toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
            AiApiClient client = new AiApiClient(base, "test-key", "m", 10, false);
            client.applyPreset(ProviderPreset.hosted("anthropic"), true);

            String testResp = "HTTP/1.1 200 OK\r\nAuthorization: Bearer " + FAKE_TOKEN + "\r\n\r\n" + TEST_BODY;
            Finding f = finding(testResp, CONTROL_BODY);
            IHttpRequestResponse b = baseline(BASE_BODY);
            AIFalsePositiveFilter filter = new AIFalsePositiveFilter(client, helpers(b.getResponse()), sink(), sink());

            filter.verifyFinding(f, b, null, null);
            filter.verifyConsensus(f, b, null, null);

            assertEquals(4, sent.size(), "one single-judge call + three lenses");
            for (String body : sent) {
                assertFalse(body.contains(FAKE_TOKEN), "the token must not leave the machine");
                assertTrue(body.contains("mallory-test-marker"), "the test response itself still goes");
            }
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
}
