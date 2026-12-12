package burp.llm;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class AnthropicCodecTest {

    @Test
    void systemGoesTopLevelAndNoSamplingParams() {
        JSONObject body = AnthropicCodec.buildRequest("claude-sonnet-5-5", Arrays.asList(
                new AnthropicCodec.Turn("system", "You are a tester."),
                new AnthropicCodec.Turn("user", "hi")), 512);
        assertEquals("You are a tester.", body.getString("system"));
        assertEquals(1, body.getJSONArray("messages").length());
        assertEquals("user", body.getJSONArray("messages").getJSONObject(0).getString("role"));
        assertFalse(body.has("temperature"));
        assertEquals(AnthropicCodec.MIN_MAX_TOKENS, body.getInt("max_tokens"), "small budgets are raised");
    }

    @Test
    void largeBudgetIsKept() {
        JSONObject body = AnthropicCodec.buildRequest("m", Arrays.asList(new AnthropicCodec.Turn("user", "x")), 16000);
        assertEquals(16000, body.getInt("max_tokens"));
    }

    @Test
    void mergesSameRoleAndStartsWithUser() {
        JSONObject body = AnthropicCodec.buildRequest("m", Arrays.asList(
                new AnthropicCodec.Turn("assistant", "earlier answer"),
                new AnthropicCodec.Turn("user", "a"),
                new AnthropicCodec.Turn("user", "b"),
                new AnthropicCodec.Turn("assistant", "c")), 100);
        JSONArray msgs = body.getJSONArray("messages");
        assertEquals("user", msgs.getJSONObject(0).getString("role"));
        assertEquals("assistant", msgs.getJSONObject(1).getString("role"));
        assertEquals("a\n\nb", msgs.getJSONObject(2).getString("content"));
        assertEquals("assistant", msgs.getJSONObject(3).getString("role"));
    }

    @Test
    void convertsResponseToChatCompletionShape() throws Exception {
        JSONObject resp = new JSONObject("{\"id\":\"msg_1\",\"model\":\"m\",\"stop_reason\":\"end_turn\","
                + "\"content\":[{\"type\":\"thinking\",\"thinking\":\"\"},{\"type\":\"text\",\"text\":\"Hello\"},"
                + "{\"type\":\"text\",\"text\":\" world\"}],"
                + "\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"cache_read_input_tokens\":2}}");
        JSONObject out = AnthropicCodec.toChatCompletion(resp);
        JSONObject choice = out.getJSONArray("choices").getJSONObject(0);
        assertEquals("Hello world", choice.getJSONObject("message").getString("content"));
        assertEquals("stop", choice.getString("finish_reason"));
        assertEquals(12, out.getJSONObject("usage").getInt("prompt_tokens"));
        assertEquals(5, out.getJSONObject("usage").getInt("completion_tokens"));
        assertEquals(17, out.getJSONObject("usage").getInt("total_tokens"));
    }

    @Test
    void maxTokensMapsToLength() throws Exception {
        JSONObject resp = new JSONObject("{\"stop_reason\":\"max_tokens\",\"content\":[]}");
        assertEquals("length", AnthropicCodec.toChatCompletion(resp)
                .getJSONArray("choices").getJSONObject(0).getString("finish_reason"));
    }

    @Test
    void refusalThrows() {
        JSONObject resp = new JSONObject("{\"stop_reason\":\"refusal\",\"content\":[]}");
        assertThrows(AnthropicCodec.RefusalException.class, () -> AnthropicCodec.toChatCompletion(resp));
    }
}
