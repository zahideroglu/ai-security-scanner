package burp.llm;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.List;

/**
 * Translates between the extension's OpenAI-style chat calls and Anthropic's Messages API.
 *
 * <p>The rest of the extension only knows the Chat Completions shape
 * ({@code choices[0].message.content} plus {@code usage}). This codec builds a
 * {@code POST /v1/messages} body from the same inputs and converts the answer back into that
 * shape, so no caller has to change.
 *
 * <p>Notes on the Messages API that drive the choices here:
 * <ul>
 *   <li>System prompts go in a top-level {@code system} field, not in {@code messages}.</li>
 *   <li>{@code messages} must start with a user turn and alternate roles; consecutive turns
 *       with the same role are merged.</li>
 *   <li>Sampling parameters ({@code temperature} etc.) are not sent: recent models reject them.</li>
 *   <li>Some models always think before answering, and thinking counts against
 *       {@code max_tokens}, so a small budget is raised to {@link #MIN_MAX_TOKENS}.</li>
 *   <li>Only {@code text} content blocks are returned; thinking blocks are dropped.</li>
 *   <li>{@code stop_reason: "refusal"} is surfaced as an exception rather than an empty answer.</li>
 * </ul>
 */
public final class AnthropicCodec {

    /** API version header value. */
    public static final String API_VERSION = "2023-06-01";

    /** Lowest max_tokens sent, so thinking cannot use up the whole budget. */
    public static final int MIN_MAX_TOKENS = 4096;

    /** A role + content pair; mirrors {@code AiApiClient.Message} without depending on it. */
    public static final class Turn {
        public final String role;
        public final String content;

        public Turn(String role, String content) {
            this.role = role;
            this.content = content;
        }
    }

    /** Thrown when the model declines to answer ({@code stop_reason: "refusal"}). */
    public static final class RefusalException extends Exception {
        public RefusalException(String message) {
            super(message);
        }
    }

    private AnthropicCodec() {}

    /** Build the JSON body for {@code POST {base}/messages}. */
    public static JSONObject buildRequest(String model, List<Turn> turns, int maxTokens) {
        StringBuilder system = new StringBuilder();
        JSONArray messages = new JSONArray();
        String lastRole = null;
        StringBuilder pending = null;

        for (Turn t : turns) {
            String content = t.content == null ? "" : t.content;
            if ("system".equalsIgnoreCase(t.role) || "developer".equalsIgnoreCase(t.role)) {
                if (system.length() > 0) system.append("\n\n");
                system.append(content);
                continue;
            }
            String role = "assistant".equalsIgnoreCase(t.role) ? "assistant" : "user";
            if (lastRole == null && "assistant".equals(role)) {
                // The first turn must come from the user.
                messages.put(message("user", "(continue)"));
            }
            if (role.equals(lastRole) && pending != null) {
                pending.append("\n\n").append(content);
            } else {
                if (pending != null) messages.put(message(lastRole, pending.toString()));
                pending = new StringBuilder(content);
                lastRole = role;
            }
        }
        if (pending != null) messages.put(message(lastRole, pending.toString()));
        if (messages.length() == 0) messages.put(message("user", "(no input)"));

        JSONObject body = new JSONObject();
        body.put("model", model);
        body.put("max_tokens", Math.max(maxTokens, MIN_MAX_TOKENS));
        if (system.length() > 0) body.put("system", system.toString());
        body.put("messages", messages);
        return body;
    }

    /**
     * Convert a Messages API response into the Chat Completions shape the extension reads:
     * {@code {"choices":[{"message":{"role":"assistant","content":...},"finish_reason":...}],
     * "usage":{"prompt_tokens":..,"completion_tokens":..,"total_tokens":..}}}.
     */
    public static JSONObject toChatCompletion(JSONObject response) throws RefusalException {
        String stop = response.optString("stop_reason", "");
        StringBuilder text = new StringBuilder();
        JSONArray content = response.optJSONArray("content");
        if (content != null) {
            for (int i = 0; i < content.length(); i++) {
                JSONObject block = content.optJSONObject(i);
                if (block != null && "text".equals(block.optString("type"))) {
                    text.append(block.optString("text", ""));
                }
            }
        }
        if ("refusal".equals(stop)) {
            throw new RefusalException("The model declined this request (stop_reason: refusal)."
                    + (text.length() > 0 ? " " + text : ""));
        }

        JSONObject message = new JSONObject();
        message.put("role", "assistant");
        message.put("content", text.toString());

        JSONObject choice = new JSONObject();
        choice.put("index", 0);
        choice.put("message", message);
        choice.put("finish_reason", mapStopReason(stop));

        JSONObject out = new JSONObject();
        out.put("id", response.optString("id", ""));
        out.put("object", "chat.completion");
        out.put("model", response.optString("model", ""));
        out.put("choices", new JSONArray().put(choice));

        JSONObject usage = response.optJSONObject("usage");
        if (usage != null) {
            long in = usage.optLong("input_tokens", 0)
                    + usage.optLong("cache_creation_input_tokens", 0)
                    + usage.optLong("cache_read_input_tokens", 0);
            long outTok = usage.optLong("output_tokens", 0);
            JSONObject u = new JSONObject();
            u.put("prompt_tokens", in);
            u.put("completion_tokens", outTok);
            u.put("total_tokens", in + outTok);
            out.put("usage", u);
        }
        return out;
    }

    static String mapStopReason(String stop) {
        if ("max_tokens".equals(stop)) return "length";
        if ("tool_use".equals(stop)) return "tool_calls";
        return "stop";
    }

    private static JSONObject message(String role, String content) {
        JSONObject m = new JSONObject();
        m.put("role", role);
        m.put("content", content);
        return m;
    }
}
