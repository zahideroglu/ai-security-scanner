package burp.engine;

import burp.ai.AITestingAgent;
import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The optional {@code "also"} list of a {@code send_request} action: up to {@link #MAX} more changes applied,
 * in order, on top of the first one, so a single request can change two things at once — a new path AND a
 * dropped Cookie (web cache deception), a Content-Type AND a matching body (content-type switching).
 *
 * <p>Pure parsing and validation, so it is unit-tested without Burp. The engine applies the changes and the
 * request guard still checks the final bytes.
 */
public final class ExtraMutations {

    /** At most this many extra changes per request. */
    public static final int MAX = 3;

    private static final Set<String> LOCATIONS = new HashSet<>(Arrays.asList(
            "param", "path", "header", "jwt", "cookie", "body"));

    private ExtraMutations() { }

    /** Outcome of {@link #parse}: the planned changes, or a message for the agent when the list is unusable. */
    public static final class Parsed {
        public final List<AITestingAgent.PlannedTest> changes;
        public final String error;

        private Parsed(List<AITestingAgent.PlannedTest> changes, String error) {
            this.changes = changes;
            this.error = error;
        }

        public boolean ok() { return error == null; }
    }

    /**
     * Parse the {@code also} array. A missing or empty array means no extra changes. Each entry needs a known
     * {@code location}; {@code target} is required except for {@code body} (whole-body replace) and
     * {@code path} given as an absolute path payload.
     */
    public static Parsed parse(JSONArray also, String description) {
        List<AITestingAgent.PlannedTest> out = new ArrayList<>();
        if (also == null || also.length() == 0) return new Parsed(out, null);
        if (also.length() > MAX) {
            return new Parsed(out, "\"also\" en fazla " + MAX + " ek değişiklik alır / takes at most " + MAX
                    + " extra changes.");
        }
        for (int i = 0; i < also.length(); i++) {
            JSONObject m = also.optJSONObject(i);
            if (m == null) {
                return new Parsed(out, "\"also\"[" + i + "] bir nesne olmalı / must be an object "
                        + "{location,target,payload}.");
            }
            String loc = m.optString("location", "").trim().toLowerCase(Locale.ROOT);
            if (!LOCATIONS.contains(loc)) {
                return new Parsed(out, "\"also\"[" + i + "].location geçersiz / invalid: '" + loc
                        + "' (param|path|header|jwt|cookie|body).");
            }
            String target = m.optString("target", "");
            String payload = m.optString("payload", "");
            boolean targetOptional = loc.equals("body") || (loc.equals("path") && payload.startsWith("/"));
            if (target.isEmpty() && !targetOptional) {
                return new Parsed(out, "\"also\"[" + i + "].target boş / empty for location=" + loc + ".");
            }
            AITestingAgent.PlannedTest t = new AITestingAgent.PlannedTest();
            t.location = loc;
            t.targetParameter = target;
            t.payload = payload;
            t.description = description;
            t.attackType = "";
            out.add(t);
        }
        return new Parsed(out, null);
    }
}
