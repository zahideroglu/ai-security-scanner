package burp;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** Reading a model reply: what is found stays the same, and no reply can keep the scanner busy. */
class ResponseAnalyzerTest {

    private static final Duration LIMIT = Duration.ofSeconds(3);

    private static ScanResult parse(String content) {
        JSONObject api = new JSONObject().put("choices", new JSONArray().put(
                new JSONObject().put("message", new JSONObject().put("content", content))));
        return new ResponseAnalyzer(0.7).parseResponse(api, "", "");
    }

    private static String repeat(char c, int n) {
        char[] a = new char[n];
        Arrays.fill(a, c);
        return new String(a);
    }

    @Test
    void readsTheObjectInsideAFenceAndProse() {
        ScanResult r = parse("Here you go:\n```json\n{\"summary\":\"ok {nested}\",\"vulnerabilities\":[{\"type\":\"IDOR\","
                + "\"severity\":\"high\",\"confidence\":0.9}]}\n```\nDone.");
        assertEquals("ok {nested}", r.getSummary());
        assertEquals(1, r.getFindings().size());
    }

    @Test
    void bracesInTheWrongOrderAreNotAnObject() {
        assertTrue(parse("} nothing here {").getFindings().isEmpty());
    }

    @Test
    void serverVersionIsReportedOnlyWhenThereIsOne() {
        assertEquals(1, parse("Server: nginx/1.18.0\n").getFindings().size());
        assertEquals(1, parse("Server: Apache 10.25").getFindings().size());
        assertEquals(0, parse("Server: nginx\n").getFindings().size());
        assertEquals(0, parse("Server: build 42. release\n").getFindings().size());
    }

    @Test
    void manyOpenBracesAreReadQuickly() {
        String hostile = repeat('{', 300_000);
        assertTimeoutPreemptively(LIMIT, () -> assertTrue(parse(hostile).getFindings().isEmpty()));
    }

    @Test
    void aLongRunOfDigitsInTheServerHeaderIsReadQuickly() {
        String hostile = "server: " + repeat('0', 300_000);
        assertTimeoutPreemptively(LIMIT, () -> assertTrue(parse(hostile).getFindings().isEmpty()));
    }
}
