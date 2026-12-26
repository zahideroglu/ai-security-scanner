package burp;

import com.sun.net.httpserver.HttpExchange;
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

import static org.junit.jupiter.api.Assertions.*;

/**
 * A local "thinking" model (Ollama: qwen3.5 and the like) reasons before it answers, and the reasoning
 * counts against the token limit of the call. With the limits this extension uses (512 for an agent step,
 * 2000 for a verdict) such a model spent the whole budget thinking and returned EMPTY content — the model
 * was connected and the extension produced nothing. A local model is therefore asked not to think.
 */
class AiApiClientLocalThinkingTest {

    private HttpServer server;
    private String base;
    private final List<JSONObject> received = Collections.synchronizedList(new ArrayList<JSONObject>());
    private volatile boolean rejectReasoningEffort;
    private volatile int rejectStatus = 400;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", ex -> {
            JSONObject req = new JSONObject(read(ex.getRequestBody()));
            received.add(req);
            if (rejectReasoningEffort && req.has("reasoning_effort")) {
                send(ex, rejectStatus, "{\"error\":{\"message\":\"Unrecognized request argument supplied: reasoning_effort\"}}");
                return;
            }
            send(ex, 200, "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}],"
                    + "\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}");
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static String read(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void send(HttpExchange ex, int status, String body) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    private Settings localSettings() {
        Settings s = Settings.getDefaults();
        s.setApiProvider("local");
        s.setLocalApiUrl(base);
        s.setLocalModel("some-thinking-model");
        return s;
    }

    private static JSONObject ask(AiApiClient client, String text) throws Exception {
        List<AiApiClient.Message> msgs = new ArrayList<>();
        msgs.add(new AiApiClient.Message("user", text));
        return client.chatCompletion(msgs, 0.0, 64);
    }

    @Test
    void aLocalModelIsAskedNotToThink() throws Exception {
        ask(AiApiClient.createClient(localSettings()), "one");

        assertEquals("none", received.get(0).optString("reasoning_effort", null));
    }

    @Test
    void thinkingCanBeLeftOnForALocalModel() throws Exception {
        Settings s = localSettings();
        s.setLocalThinkingEnabled(true);

        ask(AiApiClient.createClient(s), "one");

        assertFalse(received.get(0).has("reasoning_effort"));
    }

    @Test
    void aHostedProviderIsNeverSentTheField() throws Exception {
        Settings s = Settings.getDefaults();
        s.setApiProvider("hosted");
        s.setApiUrl(base);
        s.setApiKey("<YOUR_API_KEY>");
        s.setModel("some-hosted-model");

        ask(AiApiClient.createClient(s), "one");

        assertFalse(received.get(0).has("reasoning_effort"), "a hosted API may reject a value it does not know");
    }

    @Test
    void aServerThatDoesNotKnowTheFieldIsAskedAgainWithoutIt() throws Exception {
        rejectReasoningEffort = true;
        AiApiClient client = AiApiClient.createClient(localSettings());

        JSONObject answer = ask(client, "one");

        assertEquals("ok", answer.getJSONArray("choices").getJSONObject(0).getJSONObject("message").getString("content"));
        assertEquals(2, received.size(), "one refused attempt, one accepted");
        assertTrue(received.get(0).has("reasoning_effort"));
        assertFalse(received.get(1).has("reasoning_effort"));

        ask(client, "two");
        assertEquals(3, received.size(), "what the server refused is not sent again");
        assertFalse(received.get(2).has("reasoning_effort"));
    }

    @Test
    void aValidationErrorStatusIsUnderstoodTheSameWay() throws Exception {
        rejectReasoningEffort = true;
        rejectStatus = 422;

        JSONObject answer = ask(AiApiClient.createClient(localSettings()), "one");

        assertEquals("ok", answer.getJSONArray("choices").getJSONObject(0).getJSONObject("message").getString("content"));
    }

    @Test
    void switchingProviderOnTheLiveClientSwitchesTheBehaviour() throws Exception {
        Settings s = localSettings();
        AiApiClient client = AiApiClient.createClient(s);
        ask(client, "one");
        assertTrue(received.get(0).has("reasoning_effort"));

        s.setLocalThinkingEnabled(true);
        client.rebuildFromSettings(s);
        ask(client, "two");

        assertFalse(received.get(1).has("reasoning_effort"));
    }

    @Test
    void theChoiceSurvivesSavingAndLoadingTheSettings() {
        Settings s = Settings.getDefaults();
        assertFalse(s.isLocalThinkingEnabled(), "off by default: the token limits leave no room for it");
        s.setLocalThinkingEnabled(true);

        assertTrue(Settings.fromJSON(s.toJSON()).isLocalThinkingEnabled());
    }
}
