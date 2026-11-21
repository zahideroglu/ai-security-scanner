package burp.ai;

import burp.ai.AIFalsePositiveFilter.ValidationResult;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;

import static org.junit.jupiter.api.Assertions.*;

/** A verifier reply that contains no verdict must never be read as "confirmed". */
class VerifierReplyParsingTest {

    private final AIFalsePositiveFilter filter = new AIFalsePositiveFilter(
            null, null, new PrintWriter(new StringWriter()), new PrintWriter(new StringWriter()));

    private static JSONObject reply(String content) {
        return new JSONObject().put("choices", new JSONArray().put(
                new JSONObject().put("message", new JSONObject().put("content", content))));
    }

    @Test
    void proseQuotingAJsonSnippetIsNotAConfirmation() {
        ValidationResult r = filter.parseAIResponse(reply(
                "The server answered {\"error\":\"denied\"} so I cannot tell whether this is exploitable."));
        assertTrue(r.verificationUnavailable, "no verdict member → verification did not happen");
        assertEquals(0.0, r.confidence, 0.0001);
    }

    @Test
    void anExplicitVerdictIsHonoured() {
        ValidationResult yes = filter.parseAIResponse(reply(
                "{\"isValidVulnerability\":true,\"confidence\":0.9,\"reasoning\":\"foreign e-mail returned\"}"));
        assertTrue(yes.isValidVulnerability);
        assertFalse(yes.verificationUnavailable);

        ValidationResult no = filter.parseAIResponse(reply(
                "{\"isValidVulnerability\":false,\"confidence\":0.8,\"reasoning\":\"own data\"}"));
        assertFalse(no.isValidVulnerability);
        assertFalse(no.verificationUnavailable);

        ValidationResult res = filter.parseAIResponse(reply("{\"res\":\"enforced\",\"reason\":\"403\"}"));
        assertFalse(res.isValidVulnerability);
    }
}
