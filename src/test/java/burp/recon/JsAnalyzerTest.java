package burp.recon;

import burp.recon.JsAnalyzer.Endpoint;
import burp.recon.JsAnalyzer.Inventory;
import burp.recon.JsAnalyzer.Secret;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JsAnalyzerTest {

    private static Inventory run(String js) {
        Inventory inv = new Inventory();
        JsAnalyzer.analyzeScript(js, "https://app.test/main.js", inv);
        return inv;
    }

    private static Endpoint find(Inventory inv, String path) {
        for (Endpoint e : inv.endpoints()) if (e.path.equals(path)) return e;
        return null;
    }

    // ------------------------------------------------------------------ endpoints

    @Test
    void methodIsReadFromTheCallOrTheOptionsObject() {
        Inventory inv = run("axios.get('/api/users/me');"
                + "http.post(\"/api/orders\", body);"
                + "fetch('/api/orders/cancel', {method: 'DELETE'});"
                + "client.put(API + '/api/profile', x)");
        assertEquals("GET", find(inv, "/api/users/me").method);
        assertEquals("POST", find(inv, "/api/orders").method);
        assertEquals("DELETE", find(inv, "/api/orders/cancel").method);
        assertEquals("PUT", find(inv, "/api/profile").method);
        assertTrue(find(inv, "/api/orders").apiLike);
    }

    @Test
    void templatesAndExpressRoutesBecomePlaceholders() {
        Inventory inv = run("fetch(`${BASE}/api/accounts/${acc.id}/transactions?page=${p}`);"
                + "router.get('/users/:userId/cards', h)");
        Endpoint t = find(inv, "/api/accounts/{id}/transactions?page={p}");
        assertNotNull(t, inv.endpoints().toString());
        assertTrue(t.templated());
        assertNotNull(find(inv, "/users/{userId}/cards"));
        assertTrue(inv.params.contains("page"));
    }

    @Test
    void absoluteUrlsKeepTheirHostAndSortInternalFromOther() {
        Inventory inv = run("const a='https://api.bank.test/v2/customers';"
                + "const b='https://payments-uat.bank.test/v1/pay';"
                + "const c=\"http://10.1.2.3:8080/admin/health\";");
        Endpoint a = find(inv, "/v2/customers");
        assertEquals("api.bank.test", a.host);
        assertTrue(inv.otherHosts.contains("api.bank.test"));
        assertTrue(inv.internalHosts.contains("payments-uat.bank.test"));
        assertTrue(inv.internalHosts.contains("10.1.2.3:8080"));
    }

    @Test
    void relativeApiPathsAreKept() {
        assertNotNull(find(run("get('api/v1/limits')"), "/api/v1/limits"));
    }

    @Test
    void assetsMimeTypesDatesAndShortTokensAreNotEndpoints() {
        Inventory inv = run("a='/static/logo.svg';b='/main.chunk.js';c='/application/json';d='/MM/dd/yyyy';"
                + "e='/';f='/en';g='/a b';h='//cdn.test';i='/../x';j='/fonts/x.woff2?v=1'");
        assertTrue(inv.endpoints().isEmpty(), inv.endpoints().toString());
    }

    @Test
    void wordsThatResembleDateLettersAreStillPaths() {
        assertNotNull(find(run("go('/my/account')"), "/my/account"));
        assertNotNull(find(run("go('/api/config.json')"), "/api/config.json"));
    }

    @Test
    void aMethodLessSightingIsUpgradedNotDuplicated() {
        Inventory inv = run("const P='/api/transfer'; api.post('/api/transfer', d);");
        int n = 0;
        for (Endpoint e : inv.endpoints()) if (e.path.equals("/api/transfer")) n++;
        assertEquals(1, n);
        assertEquals("POST", find(inv, "/api/transfer").method);
    }

    // ------------------------------------------------------------------ graphql, websockets, params

    @Test
    void graphqlOperationsWebSocketsAndFieldNames() {
        Inventory inv = run("const Q = gql`query GetAccount($id: ID!) { account(id: $id) { iban } }`;"
                + "const M = `mutation ApproveLoan { approve }`;"
                + "new WebSocket('wss://rt.app.test/socket');"
                + "fd.append('isAdmin', '1'); qs.set('debug', x);"
                + "axios.post(u, null, { params: { accountId: a, role: r } })");
        assertEquals(2, inv.graphqlOps().size());
        assertEquals("mutation", inv.graphqlOps().get(1).type);
        assertEquals("ApproveLoan", inv.graphqlOps().get(1).name);
        assertTrue(inv.webSockets.contains("wss://rt.app.test/socket"));
        assertTrue(inv.params.contains("isAdmin"));
        assertTrue(inv.params.contains("debug"));
        assertTrue(inv.params.contains("accountId"));
        assertTrue(inv.params.contains("role"));
    }

    // ------------------------------------------------------------------ secrets

    @Test
    void providerSecretsAreFoundAndNeverKeptInFull() {
        String aws = "AKIA" + "QWERTYUIOPASDFGH";
        String gh = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789AB";
        Inventory inv = run("k='" + aws + "'; t=\"" + gh + "\"; -----BEGIN RSA PRIVATE KEY-----");
        List<Secret> s = inv.secrets();
        assertEquals(3, s.size(), s.toString());
        for (Secret x : s) {
            assertEquals("High", x.severity);
            assertFalse(x.masked.contains(aws));
            assertFalse(x.masked.contains(gh));
        }
        assertEquals("AKIA…ASDFGH".substring(0, 5), s.get(0).masked.substring(0, 5));
    }

    @Test
    void documentationKeysAndPlaceholdersAreIgnored() {
        Inventory inv = run("k='AKIAIOSFODNN7EXAMPLE'; apiKey: 'YOUR_API_KEY_HERE'; password='********';"
                + "client_secret: \"<client-secret>\"; secret: process.env.X");
        assertTrue(inv.secrets().isEmpty(), inv.secrets().size() + "");
    }

    @Test
    void genericSecretNeedsANamedLongValueThatIsNotASetting() {
        Inventory inv = run("cfg = { clientSecret: 'q8Zr2LwP0x7Nf3Ty' };");
        assertEquals(1, inv.secrets().size());
        assertEquals("clientSecret", inv.secrets().get(0).name);
        assertEquals("Medium", inv.secrets().get(0).severity);

        Inventory notSecrets = run("passwordMinLength: '12345678'; passwordLabel: 'auth.password.label';"
                + "tokenStorageKey: 'ACCESS_TOKEN'; resetPasswordUrl: '/auth/reset'; apiKeyHeader: 'X-Api-Key'");
        assertTrue(notSecrets.secrets().isEmpty());
        // "admin" contains "min" — the name is split into words, so a real admin password is still caught.
        assertEquals(1, run("adminPassword = 'Hq72!kLz09'").secrets().size());
        assertEquals(1, run("privateKey: 'k9F2mQ7xT4vR8wZ1'").secrets().size());
    }

    @Test
    void maskShowsOnlyTheEnds() {
        assertEquals("abcd…wxyz (26)", JsAnalyzer.mask("abcdefghijklmnopqrstuvwxyz"));
        assertEquals("ab…yz (12)", JsAnalyzer.mask("abcdefghwxyz"));
        assertEquals("…(5)", JsAnalyzer.mask("abcde"));
    }

    @Test
    void aNeighbouringCallsMethodIsNotBorrowed() {
        Inventory inv = run("fetch('/api/a', {method: 'DELETE'}); fetch('/api/b'); x = {method:'PATCH', url:'/api/c'}");
        assertEquals("DELETE", find(inv, "/api/a").method);
        assertEquals("", find(inv, "/api/b").method);
        assertEquals("PATCH", find(inv, "/api/c").method);
    }

    // ------------------------------------------------------------------ source maps, inline scripts

    @Test
    void sourceMapReferenceIsRecordedAndInlineMapsAreRead() {
        Inventory inv = run("x();\n//# sourceMappingURL=main.3f2a.js.map");
        assertEquals("main.3f2a.js.map", inv.sourceMapRefs.get("https://app.test/main.js"));

        String map = "{\"version\":3,\"sources\":[\"src/api.ts\",\"node_modules/lib/x.js\"],"
                + "\"sourcesContent\":[\"api.get('/api/internal/report')\",\"api.get('/api/from/library')\"]}";
        String data = "data:application/json;base64,"
                + Base64.getEncoder().encodeToString(map.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Inventory inline = run("y();\n//# sourceMappingURL=" + data);
        assertTrue(inline.inlineSourceMaps.contains("https://app.test/main.js"));
        assertNotNull(find(inline, "/api/internal/report"));
        // Third-party code inside the map is skipped.
        assertNull(find(inline, "/api/from/library"));
    }

    @Test
    void sourceMapAnalysisReportsHowManyFilesItLists() {
        Inventory inv = new Inventory();
        assertEquals(1, JsAnalyzer.analyzeSourceMap(
                ")]}'\n{\"sources\":[\"a.ts\"],\"sourcesContent\":[\"post('/api/x')\"]}", "m", inv));
        assertNotNull(find(inv, "/api/x"));
        assertEquals(-1, JsAnalyzer.analyzeSourceMap("<html>not a map</html>", "m", inv));
        assertEquals(-1, JsAnalyzer.analyzeSourceMap("{\"foo\":1}", "m", inv));
    }

    @Test
    void inlineScriptsOfAPageAreAnalysedButSrcScriptsAndTemplatesAreNot() {
        Inventory inv = new Inventory();
        JsAnalyzer.analyzeHtml("<html><script src=\"/a.js\">fetch('/api/never')</script>"
                + "<script>window.CFG={api:'/api/v3/session'}</script>"
                + "<script type=\"text/template\">'/api/template/only'</script></html>", "https://app.test/", inv);
        assertNotNull(find(inv, "/api/v3/session"));
        assertNull(find(inv, "/api/never"));
        assertNull(find(inv, "/api/template/only"));
    }

    // ------------------------------------------------------------------ hosts

    @Test
    void internalHostRules() {
        for (String h : new String[]{"localhost", "10.0.0.5", "172.20.1.1", "192.168.1.10", "api.corp",
                "svc.cluster.local", "dev.bank.test", "uat2.bank.test", "api-staging.bank.test", "qa-api.bank.test"}) {
            assertTrue(JsAnalyzer.isInternalHost(h), h);
        }
        for (String h : new String[]{"api.bank.test", "developer.bank.com", "contest.example.com", "172.32.0.1",
                "testimonials.shop.com", ""}) {
            assertFalse(JsAnalyzer.isInternalHost(h), h);
        }
    }

    // ------------------------------------------------------------------ found in the live run (2026-12-19)

    @Test
    void concatenatedPathsAreOneEndpointWithAPlaceholder() {
        Inventory inv = run("function b(id){ return fetch('/api/cards/' + id + '/block', {method: 'POST'}); }\n"
                + "const u = '/api/users/' + user.id; const d = \"/api/docs/\" + encodeURIComponent(doc.key) + \"/download\";");
        assertEquals("POST", find(inv, "/api/cards/{id}/block").method);
        assertNotNull(find(inv, "/api/users/{id}"));
        assertNotNull(find(inv, "/api/docs/{key}/download"));
        assertNull(find(inv, "/api/cards/"), "the head of a concatenation is not an endpoint of its own");
        assertNull(find(inv, "/block"), "nor is its tail");
        assertTrue(find(inv, "/api/cards/{id}/block").templated(), "a joined path is never verified as is");
    }

    @Test
    void privilegeOwnershipAndMoneyKeysAreCollectedAnywhere() {
        Inventory inv = run("const state = { isAdmin: false, customerNo: null, dailyLimit: 0, theme: 'x', userAgent: 1,"
                + " status: 2, user_id: 3, roles: [] };");
        assertTrue(inv.params.containsAll(java.util.Arrays.asList("isAdmin", "customerNo", "dailyLimit", "user_id", "roles")),
                inv.params.toString());
        assertFalse(inv.params.contains("theme"));
        assertFalse(inv.params.contains("userAgent"));
        assertFalse(inv.params.contains("status"));
        assertTrue(JsAnalyzer.isSensitiveKey("tenantId"));
        assertFalse(JsAnalyzer.isSensitiveKey("statusCode"));
    }

    @Test
    void aProviderKeyKeepsTheNameItWasAssignedTo() {
        Inventory inv = run("const AWS_ACCESS_KEY_ID = 'AKIA" + "Z7Q3RT5UV2WX9Y4P';");
        assertEquals("AWS_ACCESS_KEY_ID", inv.secrets().get(0).name);
        assertEquals("", run("x('AKIA" + "Z7Q3RT5UV2WX9Y4P')").secrets().get(0).name);
    }
}
