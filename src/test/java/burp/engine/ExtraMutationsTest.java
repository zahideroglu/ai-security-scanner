package burp.engine;

import org.json.JSONArray;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** The optional "also" list of send_request: extra changes on the same request. */
class ExtraMutationsTest {

    @Test
    void missingOrEmptyMeansNoExtraChanges() {
        assertTrue(ExtraMutations.parse(null, "d").ok());
        assertTrue(ExtraMutations.parse(null, "d").changes.isEmpty());
        assertTrue(ExtraMutations.parse(new JSONArray(), "d").changes.isEmpty());
    }

    @Test
    void changesKeepTheirOrderAndFields() {
        JSONArray a = new JSONArray("[{\"location\":\"header\",\"target\":\"Cookie\",\"payload\":\"\"},"
                + "{\"location\":\"BODY\",\"payload\":\"a=1\"}]");
        ExtraMutations.Parsed p = ExtraMutations.parse(a, "wcd");
        assertTrue(p.ok(), p.error);
        assertEquals(2, p.changes.size());
        assertEquals("header", p.changes.get(0).location);
        assertEquals("Cookie", p.changes.get(0).targetParameter);
        assertEquals("", p.changes.get(0).payload);
        assertEquals("body", p.changes.get(1).location);
        assertEquals("wcd", p.changes.get(1).description);
    }

    @Test
    void moreThanTheLimitIsRefused() {
        JSONArray a = new JSONArray();
        for (int i = 0; i <= ExtraMutations.MAX; i++) {
            a.put(new org.json.JSONObject().put("location", "header").put("target", "X-" + i).put("payload", "1"));
        }
        ExtraMutations.Parsed p = ExtraMutations.parse(a, "d");
        assertFalse(p.ok());
        assertTrue(p.changes.isEmpty());
    }

    @Test
    void unknownLocationNonObjectOrMissingTargetIsRefused() {
        assertFalse(ExtraMutations.parse(new JSONArray("[{\"location\":\"raw\",\"target\":\"x\"}]"), "d").ok());
        assertFalse(ExtraMutations.parse(new JSONArray("[{\"target\":\"x\"}]"), "d").ok());
        assertFalse(ExtraMutations.parse(new JSONArray("[\"header\"]"), "d").ok());
        assertFalse(ExtraMutations.parse(new JSONArray("[{\"location\":\"header\",\"payload\":\"x\"}]"), "d").ok());
        assertFalse(ExtraMutations.parse(new JSONArray("[{\"location\":\"path\",\"payload\":\"rel\"}]"), "d").ok());
    }

    @Test
    void wholePathAndWholeBodyNeedNoTarget() {
        assertTrue(ExtraMutations.parse(new JSONArray("[{\"location\":\"path\",\"payload\":\"/a/b.css\"}]"), "d").ok());
        assertTrue(ExtraMutations.parse(new JSONArray("[{\"location\":\"body\",\"payload\":\"\"}]"), "d").ok());
    }
}
