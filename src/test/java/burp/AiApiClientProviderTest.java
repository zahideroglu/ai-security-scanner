package burp;

import burp.llm.ProviderPreset;
import com.sun.net.httpserver.HttpServer;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

/** End-to-end checks of the provider layer against a tiny local HTTP server. */
class AiApiClientProviderTest {

    private HttpServer server;
    private String base;
    private final List<String> bodies = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, String> headers = new ConcurrentHashMap<>();

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/messages", ex -> {
            String body = read(ex.getRequestBody());
            bodies.add(body);
            headers.put("x-api-key", String.valueOf(ex.getRequestHeaders().getFirst("x-api-key")));
            headers.put("anthropic-version", String.valueOf(ex.getRequestHeaders().getFirst("anthropic-version")));
            headers.put("authorization", String.valueOf(ex.getRequestHeaders().getFirst("Authorization")));
            // Echo the user text back so the test can see what the "cloud" received.
            String userText = new JSONObject(body).getJSONArray("messages").getJSONObject(0).getString("content");
            JSONObject resp = new JSONObject()
                    .put("id", "msg_1").put("model", "m").put("stop_reason", "end_turn")
                    .put("content", new org.json.JSONArray().put(new JSONObject().put("type", "text").put("text", "seen: " + userText)))
                    .put("usage", new JSONObject().put("input_tokens", 3).put("output_tokens", 2));
            send(ex, 200, resp.toString());
        });
        server.createContext("/v1/chat/completions", ex -> {
            String body = read(ex.getRequestBody());
            bodies.add(body);
            headers.put("authorization", String.valueOf(ex.getRequestHeaders().getFirst("Authorization")));
            headers.put("api-key", String.valueOf(ex.getRequestHeaders().getFirst("api-key")));
            JSONObject req = new JSONObject(body);
            if (req.has("max_tokens")) {
                send(ex, 400, "{\"error\":{\"message\":\"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.\"}}");
                return;
            }
            if (req.has("temperature")) {
                send(ex, 400, "{\"error\":{\"message\":\"Unsupported value: 'temperature' does not support 0.3 with this model. Only the default (1) value is supported.\"}}");
                return;
            }
            JSONObject resp = new JSONObject()
                    .put("choices", new org.json.JSONArray().put(new JSONObject()
                            .put("message", new JSONObject().put("role", "assistant").put("content", "ok"))))
                    .put("usage", new JSONObject().put("prompt_tokens", 1).put("completion_tokens", 1).put("total_tokens", 2));
            send(ex, 200, resp.toString());
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void anthropicPresetSpeaksMessagesApiAndRestoresSecrets() throws Exception {
        AiApiClient c = new AiApiClient(base, "test-key", "claude-sonnet-5-5", 10, false);
        c.applyPreset(ProviderPreset.hosted("anthropic"), true);
        List<AiApiClient.Message> msgs = new ArrayList<>();
        msgs.add(new AiApiClient.Message("system", "sys"));
        msgs.add(new AiApiClient.Message("user", "Authorization: Bearer super-secret-token"));

        JSONObject out = c.chatCompletion(msgs, 0.3, 100);

        String sent = bodies.get(0);
        assertFalse(sent.contains("super-secret-token"), "secret must not leave the machine");
        assertTrue(sent.contains("[[REDACTED_AUTH_1]]"));
        assertFalse(new JSONObject(sent).has("temperature"));
        assertEquals("test-key", headers.get("x-api-key"));
        assertEquals("null", headers.get("authorization"));
        assertNotEquals("null", headers.get("anthropic-version"));
        String content = out.getJSONArray("choices").getJSONObject(0).getJSONObject("message").getString("content");
        assertEquals("seen: Authorization: Bearer super-secret-token", content, "placeholder restored in the answer");
        assertEquals(5, out.getJSONObject("usage").getInt("total_tokens"));
    }

    @Test
    void redactionOffSendsTextAsIs() throws Exception {
        AiApiClient c = new AiApiClient(base, "k", "m", 10, false);
        c.applyPreset(ProviderPreset.hosted("anthropic"), false);
        List<AiApiClient.Message> msgs = new ArrayList<>();
        msgs.add(new AiApiClient.Message("user", "Cookie: sid=abc"));
        c.chatCompletion(msgs, 0.3, 100);
        assertTrue(bodies.get(0).contains("sid=abc"));
    }

    @Test
    void openAiAdaptsToNewerModelParameters() throws Exception {
        AiApiClient c = new AiApiClient(base, "k", "m", 10, false);
        c.applyPreset(ProviderPreset.hosted("openai"), false);
        List<AiApiClient.Message> msgs = new ArrayList<>();
        msgs.add(new AiApiClient.Message("user", "hi"));
        JSONObject out = c.chatCompletion(msgs, 0.3, 100);
        assertEquals("ok", out.getJSONArray("choices").getJSONObject(0).getJSONObject("message").getString("content"));
        assertEquals(3, bodies.size(), "one retry per rejected parameter");
        JSONObject last = new JSONObject(bodies.get(2));
        assertTrue(last.has("max_completion_tokens"));
        assertFalse(last.has("temperature"));
        assertEquals("Bearer k", headers.get("authorization"));

        // Learned settings are reused: the next call goes through first time.
        bodies.clear();
        msgs.add(new AiApiClient.Message("user", "again"));
        c.chatCompletion(msgs, 0.3, 100);
        assertEquals(1, bodies.size());
    }

    @Test
    void azurePresetUsesApiKeyHeader() throws Exception {
        AiApiClient c = new AiApiClient(base, "az-key", "m", 10, false);
        c.applyPreset(ProviderPreset.hosted("azure"), false);
        List<AiApiClient.Message> msgs = new ArrayList<>();
        msgs.add(new AiApiClient.Message("user", "hi"));
        c.chatCompletion(msgs, 0.3, 100);
        assertEquals("az-key", headers.get("api-key"));
        assertEquals("null", headers.get("authorization"));
    }

    private static String read(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) >= 0) bos.write(buf, 0, n);
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void send(com.sun.net.httpserver.HttpExchange ex, int code, String body) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}
