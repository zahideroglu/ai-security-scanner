package burp.playbook;

import burp.IParameter;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class PlaybookRouterTest {

    private static PlaybookRouter.Param p(String name, String value, byte type) {
        return new PlaybookRouter.Param(name, value, type);
    }

    private static Set<String> signals(String method, String path, List<String> headers,
                                       List<PlaybookRouter.Param> params, String body) {
        return PlaybookRouter.computeSignals(method, path, headers, params, body, body);
    }

    private static Playbook skill(String id, String when) {
        String fm = "---\nid: " + id + "\ntitle: T\nvulnClass: V\nfocusKey:\nseverityHint: Low\nrequiresSessions: false\n"
                + (when == null ? "" : "when: " + when + "\n") + "---\nbody";
        return Playbook.parse(id, fm);
    }

    @Test
    void writeMethodsAreWriteSignal() {
        assertTrue(signals("POST", "/a", null, null, "").contains(PlaybookRouter.SIG_WRITE));
        assertTrue(signals("delete", "/a", null, null, "").contains(PlaybookRouter.SIG_WRITE));
        assertFalse(signals("GET", "/a", null, null, "").contains(PlaybookRouter.SIG_WRITE));
        assertFalse(signals("OPTIONS", "/a", null, null, "").contains(PlaybookRouter.SIG_WRITE));
    }

    @Test
    void urlParameterIsDetectedByNameOrValue() {
        assertTrue(PlaybookRouter.looksLikeUrlParam("anything", "https://example.com/x"));
        assertTrue(PlaybookRouter.looksLikeUrlParam("avatar_url", "cdn.example.com/a.png"));
        assertTrue(PlaybookRouter.looksLikeUrlParam("next", "/account"));
        assertFalse(PlaybookRouter.looksLikeUrlParam("next", "2"));
        assertFalse(PlaybookRouter.looksLikeUrlParam("target", "_blank"));
        assertFalse(PlaybookRouter.looksLikeUrlParam("name", "alice"));

        Set<String> s = signals("GET", "/preview", null,
                Collections.singletonList(p("url", "http://internal/x", IParameter.PARAM_URL)), "");
        assertTrue(s.contains(PlaybookRouter.SIG_URL_PARAM));
        Set<String> cookie = signals("GET", "/", null,
                Collections.singletonList(p("redirect", "https://a.b/", IParameter.PARAM_COOKIE)), "");
        assertFalse(cookie.contains(PlaybookRouter.SIG_URL_PARAM), "cookies are not fetched by the server");
    }

    @Test
    void graphqlIsDetectedByPathOrBody() {
        assertTrue(signals("POST", "/api/graphql", null, null, "").contains(PlaybookRouter.SIG_GRAPHQL));
        assertTrue(signals("POST", "/api", null, null, "{\"query\":\"query { me { id } }\"}")
                .contains(PlaybookRouter.SIG_GRAPHQL));
        assertTrue(signals("POST", "/api", null, null, "{\"query\": \"{ users { id } }\"}")
                .contains(PlaybookRouter.SIG_GRAPHQL));
        assertFalse(signals("POST", "/search", null, null, "{\"query\":\"shoes\"}")
                .contains(PlaybookRouter.SIG_GRAPHQL));
        assertTrue(signals("GET", "/gql", null,
                Collections.singletonList(p("query", "mutation { x }", IParameter.PARAM_URL)), "")
                .contains(PlaybookRouter.SIG_GRAPHQL));
    }

    @Test
    void multipartAndOauthAndIdSignals() {
        Set<String> up = signals("POST", "/upload",
                Arrays.asList("POST /upload HTTP/1.1", "Content-Type: multipart/form-data; boundary=x"), null, "");
        assertTrue(up.contains(PlaybookRouter.SIG_MULTIPART));

        assertTrue(signals("GET", "/oauth/authorize", null, null, "").contains(PlaybookRouter.SIG_OAUTH));
        assertTrue(signals("GET", "/login", null,
                Collections.singletonList(p("redirect_uri", "https://app/cb", IParameter.PARAM_URL)), "")
                .contains(PlaybookRouter.SIG_OAUTH));
        assertFalse(signals("GET", "/authors", null, null, "").contains(PlaybookRouter.SIG_OAUTH));

        assertTrue(signals("GET", "/api/orders/1234", null, null, "").contains(PlaybookRouter.SIG_ID));
        assertTrue(signals("GET", "/api/x", Collections.singletonList("Authorization: Bearer abc"), null, "")
                .contains(PlaybookRouter.SIG_AUTH));
    }

    @Test
    void whenLineDecidesMatching() {
        Set<String> s = new HashSet<>(Arrays.asList(PlaybookRouter.SIG_GRAPHQL, PlaybookRouter.SIG_WRITE));
        assertTrue(PlaybookRouter.matches(skill("x", "graphql"), s));
        assertTrue(PlaybookRouter.matches(skill("x", "oauth, write"), s));
        assertFalse(PlaybookRouter.matches(skill("x", "multipart"), s));
        assertTrue(PlaybookRouter.matches(skill("x", "any"), Collections.emptySet()));
        // A user skill without when: runs everywhere.
        assertTrue(PlaybookRouter.matches(skill("my-own", null), Collections.emptySet()));
        // A built-in id without when: keeps its old rule.
        assertFalse(PlaybookRouter.matches(skill("auth-jwt", null), Collections.singleton(PlaybookRouter.SIG_AUTH)));
        assertTrue(PlaybookRouter.matches(skill("auth-jwt", null), Collections.singleton(PlaybookRouter.SIG_JWT)));
    }

    @Test
    void safeRunsDropSkillsThatNeedWrites() {
        Playbook upload = skill("file-upload", "multipart");
        Playbook race = skill("race-condition", "write");
        Playbook ssrf = skill("ssrf", "url-param");
        Playbook legacyRace = skill("race-condition", null);
        assertTrue(PlaybookRouter.needsStateChange(upload));
        assertTrue(PlaybookRouter.needsStateChange(race));
        assertTrue(PlaybookRouter.needsStateChange(legacyRace));
        assertFalse(PlaybookRouter.needsStateChange(ssrf));
        List<Playbook> kept = PlaybookRouter.dropStateChanging(Arrays.asList(upload, ssrf, race));
        assertEquals(1, kept.size());
        assertEquals("ssrf", kept.get(0).id);
        assertNull(PlaybookRouter.dropStateChanging(null));
    }

    // ----- api-security / cache-deception (two-signal rules)

    @Test
    void apiSignalComesFromPathOrJsonTypes() {
        assertTrue(signals("GET", "/api/users/me", null, null, "").contains(PlaybookRouter.SIG_API));
        assertTrue(signals("GET", "/shop/v2/orders", null, null, "").contains(PlaybookRouter.SIG_API));
        assertTrue(signals("GET", "/rest", null, null, "").contains(PlaybookRouter.SIG_API));
        assertTrue(signals("GET", "/x", Arrays.asList("GET /x HTTP/1.1", "Accept: application/json"), null, "")
                .contains(PlaybookRouter.SIG_API));
        assertTrue(signals("POST", "/x", Arrays.asList("POST /x HTTP/1.1", "Content-Type: application/json"),
                null, "{}").contains(PlaybookRouter.SIG_API));
        // Look-alikes are not APIs.
        assertFalse(signals("GET", "/apidocs/intro", null, null, "").contains(PlaybookRouter.SIG_API));
        assertFalse(signals("GET", "/video/v12345", null, null, "").contains(PlaybookRouter.SIG_API));
        assertFalse(signals("GET", "/index.html", Arrays.asList("GET / HTTP/1.1", "Accept: text/html"), null, "")
                .contains(PlaybookRouter.SIG_API));
    }

    @Test
    void cacheSignalComesOnlyFromCacheOrCdnResponseHeaders() {
        for (String h : new String[]{"X-Cache: HIT", "CF-Cache-Status: DYNAMIC", "Age: 12", "Via: 1.1 varnish",
                "Via: 1.1 abc.cloudfront.net (CloudFront)", "Server: cloudflare", "X-Served-By: cache-fra1"}) {
            assertTrue(PlaybookRouter.isCached(Arrays.asList("HTTP/1.1 200 OK", h)), h);
        }
        assertFalse(PlaybookRouter.isCached(null));
        assertFalse(PlaybookRouter.isCached(Arrays.asList("HTTP/1.1 200 OK", "Server: nginx",
                "Cache-Control: no-store", "Via: 1.1 internal-proxy")));
        Set<String> s = PlaybookRouter.computeSignals("GET", "/account", null, null, "", "",
                Arrays.asList("HTTP/1.1 200 OK", "X-Cache: MISS"));
        assertTrue(s.contains(PlaybookRouter.SIG_CACHE));
        // The request's own headers never decide it.
        assertFalse(signals("GET", "/account", Arrays.asList("GET /account HTTP/1.1", "X-Cache: HIT"), null, "")
                .contains(PlaybookRouter.SIG_CACHE));
    }

    @Test
    void apiSecurityNeedsAnApiCallWithCredentials() {
        Playbook api = skill("api-security", null);
        assertTrue(PlaybookRouter.matches(api, set(PlaybookRouter.SIG_API, PlaybookRouter.SIG_AUTH)));
        assertFalse(PlaybookRouter.matches(api, set(PlaybookRouter.SIG_API)));
        assertFalse(PlaybookRouter.matches(api, set(PlaybookRouter.SIG_AUTH)));
    }

    @Test
    void cacheDeceptionNeedsACachedAuthenticatedRead() {
        Playbook wcd = skill("cache-deception", null);
        assertTrue(PlaybookRouter.matches(wcd, set(PlaybookRouter.SIG_CACHE, PlaybookRouter.SIG_AUTH)));
        assertFalse(PlaybookRouter.matches(wcd, set(PlaybookRouter.SIG_CACHE)));
        assertFalse(PlaybookRouter.matches(wcd, set(PlaybookRouter.SIG_AUTH)));
        assertFalse(PlaybookRouter.matches(wcd,
                set(PlaybookRouter.SIG_CACHE, PlaybookRouter.SIG_AUTH, PlaybookRouter.SIG_WRITE)));
        // Reads only, so it survives a read-only run.
        assertFalse(PlaybookRouter.needsStateChange(wcd));
    }

    private static Set<String> set(String... sigs) {
        return new HashSet<>(Arrays.asList(sigs));
    }
}
