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
}
