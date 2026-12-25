package burp.recon;

import burp.recon.JsAnalyzer.Endpoint;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The decisions of the JS surface step that do not need Burp: what may be sent, and where. */
class JsSurfaceScannerTest {

    private static Endpoint ep(String method, String path) {
        return new Endpoint(method, "", path, "https://app.test/main.js", true);
    }

    @Test
    void onlyConcreteReadEndpointsWithoutActionWordsAreVerified() {
        List<Endpoint> picked = JsSurfaceScanner.selectForVerification(Arrays.asList(
                ep("", "/api/accounts/summary"),
                ep("GET", "/api/cards"),
                ep("POST", "/api/cards"),                 // not a GET
                ep("", "/api/accounts/{id}"),             // template
                ep("", "/api/auth/logout"),               // ends the session
                ep("GET", "/api/cards/block"),            // action word
                ep("", "/api/orders/deleteAll"),          // camelCase action word
                ep("", "/api/notifications/mark_read"),
                ep("GET", "/api/settings"),               // "set" inside a word is not an action
                ep("", "/api/addresses")),                // "add" inside a word is not an action
                30);
        List<String> paths = new java.util.ArrayList<>();
        for (Endpoint e : picked) paths.add(e.path);
        // GET-confirmed first, then method-unknown.
        assertEquals(Arrays.asList("/api/cards", "/api/settings", "/api/accounts/summary", "/api/addresses"), paths);
    }

    @Test
    void verificationIsCappedAndDeduplicatedByTemplate() {
        List<Endpoint> many = new java.util.ArrayList<>();
        for (int i = 0; i < 50; i++) many.add(ep("", "/api/items" + i));
        assertEquals(30, JsSurfaceScanner.selectForVerification(many, 30).size());
        // Same template (id-only difference) is one request.
        assertEquals(1, JsSurfaceScanner.selectForVerification(Arrays.asList(
                ep("", "/api/items/41"), ep("", "/api/items/42")), 30).size());
    }

    @Test
    void actionWords() {
        assertTrue(JsSurfaceScanner.hasActionWord("/api/user/disable"));
        assertTrue(JsSurfaceScanner.hasActionWord("/api/transferMoney"));
        assertTrue(JsSurfaceScanner.hasActionWord("/api/x.send?y=1"));
        assertFalse(JsSurfaceScanner.hasActionWord("/api/payments-history"));
        assertFalse(JsSurfaceScanner.hasActionWord("/api/dataset/runs"));
        assertFalse(JsSurfaceScanner.hasActionWord("/api/profile?send=1"));
    }

    @Test
    void declaredSourceMapsComeFirstAndVendorBundlesAreNotGuessed() {
        Set3 s = new Set3("https://app.test/static/js/main.1a.js", "https://app.test/static/js/vendor.2b.js",
                "https://app.test/static/js/chunk.3c.js");
        Map<String, String> refs = new HashMap<>();
        refs.put("https://app.test/static/js/chunk.3c.js", "../maps/chunk.3c.js.map?v=1");
        List<String> c = JsSurfaceScanner.sourceMapCandidates(s.set, refs,
                new HashSet<>(Collections.singletonList("https://app.test/static/js/main.1a.js.map")));
        assertEquals(Collections.singletonList("https://app.test/static/maps/chunk.3c.js.map"), c);
    }

    @Test
    void dataUriAndBrokenReferencesAreNotFetched() {
        assertNull(JsSurfaceScanner.resolve("https://app.test/a.js", "data:application/json;base64,e30="));
        assertNull(JsSurfaceScanner.resolve("not a url", "x.map"));
        assertEquals("https://cdn.test/m/a.js.map", JsSurfaceScanner.resolve("https://app.test/a.js", "https://cdn.test/m/a.js.map"));
    }

    @Test
    void siblingHostsShareABaseDomain() {
        assertEquals("bank.com", JsSurfaceScanner.baseDomain("static.app.bank.com"));
        assertEquals("bank.com.tr", JsSurfaceScanner.baseDomain("api.bank.com.tr"));
        assertEquals("bank.co.uk", JsSurfaceScanner.baseDomain("www.bank.co.uk"));
        assertEquals("10.0.0.1", JsSurfaceScanner.baseDomain("10.0.0.1"));
        assertEquals("localhost", JsSurfaceScanner.baseDomain("localhost"));
    }

    @Test
    void templateHeadersDropTheRequestLineBodyCacheAndRoutingOverrides() {
        List<String> h = JsSurfaceScanner.templateHeaders(Arrays.asList(
                "POST /api/x HTTP/1.1", "Host: app.test", "Cookie: s=1", "Content-Type: application/json",
                "Content-Length: 10", "If-None-Match: \"e\"", "X-HTTP-Method-Override: DELETE",
                "X-Original-URL: /admin", "Authorization: Bearer t"));
        assertEquals(Arrays.asList("Host: app.test", "Cookie: s=1", "Authorization: Bearer t"), h);
    }

    @Test
    void findingLocationIsTheScriptNotTheInlineOrMapEntry() {
        assertEquals("https://app.test/", JsSurfaceScanner.scriptUrlOf("https://app.test/#inline-3"));
        assertEquals("https://app.test/a.js.map", JsSurfaceScanner.scriptUrlOf("https://app.test/a.js.map!src/api.ts"));
        assertEquals("api", JsSurfaceScanner.firstSegment("/api/v1/x?y=/z"));
        assertEquals("", JsSurfaceScanner.firstSegment("/health"));
    }

    private static final class Set3 {
        final java.util.Set<String> set;
        Set3(String... s) { set = new LinkedHashSet<>(Arrays.asList(s)); }
    }
}
