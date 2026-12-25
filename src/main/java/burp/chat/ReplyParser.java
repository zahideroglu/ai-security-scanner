package burp.chat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Reads one model reply: what it says to the user and which tools it wants to call.
 *
 * <p>Expected: {@code {"say":"…","calls":[{"tool":"send","args":{…}}]}}. A reply without calls ends the turn.
 * Small models drift from that, so {@code {"tool":…,"args":…}} is accepted too, and text around the object or a
 * reply that is only text is taken as something said. What is never done is guessing a call: a reply that looks
 * like it wanted one but cannot be read is {@link #malformed}, and the model is asked again.
 */
public final class ReplyParser {

    /** Most calls taken from one reply; the rest are dropped and the model is told. */
    public static final int MAX_CALLS = 5;

    public static final class Wanted {
        public final String tool;
        public final JSONObject args;
        Wanted(String tool, JSONObject args) { this.tool = tool; this.args = args; }
    }

    public final String say;
    public final List<Wanted> calls;
    public final boolean malformed;
    public final int dropped;

    private ReplyParser(String say, List<Wanted> calls, boolean malformed, int dropped) {
        this.say = say == null ? "" : say.trim();
        this.calls = Collections.unmodifiableList(calls);
        this.malformed = malformed;
        this.dropped = dropped;
    }

    public static ReplyParser parse(String content) {
        String text = content == null ? "" : stripThinking(content).trim();
        if (text.isEmpty()) return new ReplyParser("", new ArrayList<Wanted>(), true, 0);

        for (int from = text.indexOf('{'); from >= 0; from = text.indexOf('{', from + 1)) {
            int end = objectEnd(text, from);
            if (end < 0) break;
            JSONObject o;
            try { o = new JSONObject(text.substring(from, end)); } catch (Exception e) { continue; }
            if (!isReply(o)) { from = end - 1; continue; }
            return fromObject(o, text.substring(0, from));
        }
        // No readable reply object. A half-written one is a call we could not read, not an answer.
        if (text.contains("\"calls\"") || text.contains("\"tool\"")) {
            return new ReplyParser("", new ArrayList<Wanted>(), true, 0);
        }
        return new ReplyParser(text, new ArrayList<Wanted>(), false, 0);
    }

    private static boolean isReply(JSONObject o) {
        return o.has("say") || o.opt("calls") instanceof JSONArray || o.opt("tool") instanceof String;
    }

    private static ReplyParser fromObject(JSONObject o, String before) {
        List<Wanted> calls = new ArrayList<>();
        int dropped = 0;
        boolean bad = false;
        JSONArray arr = o.optJSONArray("calls");
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                JSONObject c = arr.optJSONObject(i);
                String tool = c == null ? "" : c.optString("tool", "").trim();
                if (tool.isEmpty()) { bad = true; continue; }
                if (calls.size() >= MAX_CALLS) { dropped++; continue; }
                calls.add(new Wanted(tool, argsOf(c)));
            }
        } else if (!o.optString("tool", "").trim().isEmpty()) {
            calls.add(new Wanted(o.optString("tool").trim(), argsOf(o)));
        }
        String say = o.optString("say", "");
        if (say.trim().isEmpty()) say = before.replace("```json", "").replace("```", "");
        return new ReplyParser(say, calls, calls.isEmpty() && (bad || say.trim().isEmpty()), dropped);
    }

    private static JSONObject argsOf(JSONObject c) {
        JSONObject a = c.optJSONObject("args");
        return a == null ? new JSONObject() : a;
    }

    /** Reasoning some local models print before the answer. */
    private static String stripThinking(String s) {
        int close = s.lastIndexOf("</think>");
        return close >= 0 ? s.substring(close + "</think>".length()) : s;
    }

    /** Index just after the object that opens at {@code from}; -1 when it never closes. */
    static int objectEnd(String s, int from) {
        int depth = 0;
        boolean str = false;
        for (int i = from; i < s.length(); i++) {
            char c = s.charAt(i);
            if (str) {
                if (c == '\\') i++;
                else if (c == '"') str = false;
            } else if (c == '"') str = true;
            else if (c == '{') depth++;
            else if (c == '}' && --depth == 0) return i + 1;
        }
        return -1;
    }
}
