package burp.task;

import burp.i18n.I18n;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/** What a typed address may be. It becomes a request line and a Host header, so what is refused matters most. */
class ManualTargetTest {

    private static ManualTarget ok(String s) throws Exception { return ManualTarget.parse(s); }

    private static void refused(String s, String key) {
        ManualTarget.Refused e = assertThrows(ManualTarget.Refused.class, () -> ManualTarget.parse(s), "accepted: " + s);
        assertEquals(key, e.key, s);
        assertNotEquals(key, I18n.t(key), "the reason has a text");
    }

    @Test
    void aBareHostIsHttps() throws Exception {
        ManualTarget t = ok("  Example.COM ");
        assertEquals("https", t.protocol);
        assertEquals("example.com", t.host);
        assertEquals(443, t.port);
        assertEquals("/", t.file);
        assertEquals("https://example.com", t.label());
        assertFalse(t.schemeTyped);
        assertTrue(t.rootOnly());
    }

    @Test
    void portSchemeAndPathAreKept() throws Exception {
        assertEquals("https://example.com:8443", ok("example.com:8443").label());
        assertEquals("http://example.com", ok("example.com:80").label());
        assertEquals("http://example.com:8080", ok("http://example.com:8080/").label());
        assertEquals("https://example.com", ok("HTTPS://example.com:443").label());
        assertEquals("/app/list?id=1", ok("https://example.com/app/list?id=1#top").file);
        assertEquals("/?q=1", ok("example.com?q=1").file);
        assertEquals("/?u=http://b.test/", ok("example.com/?u=http://b.test/").file);
        assertEquals("example.com", ok("example.com/?u=http://b.test/").host);
        assertEquals("http://localhost:3000", ok("http://localhost:3000").label());
        assertEquals("http://10.0.0.5", ok("http://10.0.0.5").label());
        assertEquals("my_app.test", ok("my_app.test").host);
    }

    @Test
    void theLabelNeverShowsTheQuery() throws Exception {
        assertEquals("https://example.com/cb", ok("example.com/cb?token=abc").label());
    }

    @Test
    void internationalNamesAndPathsBecomeAscii() throws Exception {
        Locale before = Locale.getDefault();
        try {
            Locale.setDefault(new Locale("tr", "TR"));
            assertEquals("xn--rnek-4qa.com", ok("örnek.com").host);
            assertEquals("istanbul.test", ok("ISTANBUL.test").host, "no dotless i under a Turkish locale");
            assertEquals("/%C3%BCr%C3%BCn", ok("a.test/ürün").file);
            assertEquals("/%7Bid%7D", ok("a.test/{id}").file);
        } finally {
            Locale.setDefault(before);
        }
    }

    @Test
    void whatIsNotAnAddressIsRefused() {
        for (String s : new String[]{"", "   ", null, "a b.test", "a.test/x y", "*.example.com", "example..com",
                ".example.com", "-a.test", "a.test:", "a.test:0", "a.test:70000", "a.test:8a", "a:1:2", "https://",
                "https:///x", "/path", "2130706433", "10.1", "256.1.1.1", "010.0.0.1", "[::1]", "a.test\\@b.test",
                "javascript:alert(1)", "<script>", "a,b.test"}) {
            refused(s, "task.ui.manual.invalid");
        }
    }

    @Test
    void nothingCanSplitTheRequest() {
        refused("a.test\r\nX-Injected: 1", "task.ui.manual.invalid");
        refused("a.test/x\nGET /y", "task.ui.manual.invalid");
        refused("a.test/\u0000x", "task.ui.manual.invalid");
        refused("a.test/\u2028x", "task.ui.manual.invalid");
        StringBuilder longOne = new StringBuilder("a.test/");
        while (longOne.length() <= ManualTarget.MAX_LENGTH) longOne.append('x');
        refused(longOne.toString(), "task.ui.manual.invalid");
    }

    @Test
    void otherSchemesAndCredentialsHaveTheirOwnReason() {
        refused("ftp://a.test", "task.ui.manual.scheme");
        refused("file:///etc/passwd", "task.ui.manual.scheme");
        refused("https://user:pw@a.test/", "task.ui.manual.userinfo");
        refused("trusted.test@evil.test", "task.ui.manual.userinfo");
    }
}
