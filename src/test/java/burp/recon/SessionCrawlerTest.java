package burp.recon;

import org.junit.jupiter.api.Test;

import java.net.URL;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class SessionCrawlerTest {

    private static final String ORIGIN = "http://bank.test:8080";

    /** A fake site: path(+query) → page, optionally per identity; records every request as "id path". */
    private static final class Site implements SessionCrawler.Fetcher {
        final Map<String, SessionCrawler.Page> pages = new HashMap<>();
        final Map<String, SessionCrawler.Page> adminPages = new HashMap<>(); // identity 1 only
        final List<String> requests = new ArrayList<>();

        Site page(String path, String... links) {
            pages.put(path, html(links));
            return this;
        }

        @Override
        public SessionCrawler.Page get(URL url, int identity) {
            String p = url.getFile().isEmpty() ? "/" : url.getFile();
            requests.add(identity + " " + p);
            if (identity == 1 && adminPages.containsKey(p)) return adminPages.get(p);
            SessionCrawler.Page page = pages.get(p);
            return page != null ? page : new SessionCrawler.Page(404, "text/html", "", null);
        }

        List<String> paths() {
            List<String> out = new ArrayList<>();
            for (String r : requests) out.add(r.substring(r.indexOf(' ') + 1));
            return out;
        }
    }

    private static SessionCrawler.Page html(String... links) {
        StringBuilder sb = new StringBuilder("<html><body>");
        for (String l : links) sb.append("<a href=\"").append(l).append("\">x</a>\n");
        return new SessionCrawler.Page(200, "text/html; charset=utf-8", sb.append("</body></html>").toString(), null);
    }

    private static URL u(String s) throws Exception {
        return new URL(s);
    }

    private static SessionCrawler.Outcome run(Site site, int identities) throws Exception {
        return SessionCrawler.crawl(u(ORIGIN + "/"), Collections.singletonList(u(ORIGIN + "/")), identities, site,
                () -> false);
    }

    @Test
    void itFollowsOnlyLinksOnTheSeedsOwnSchemeHostAndPort() throws Exception {
        Site site = new Site()
                .page("/", "/accounts", "about", "http://evil.test/x", "https://bank.test:8080/tls",
                        "http://bank.test:8081/other-port", "//evil.test/proto-relative", "javascript:alert(1)",
                        "mailto:a@b.test", "data:text/html,hi", "/logo.png", "#top")
                .page("/accounts", "/accounts/5001/transactions");
        SessionCrawler.Outcome o = run(site, 1);

        assertEquals(Arrays.asList("/", "/accounts", "/about", "/accounts/5001/transactions"), site.paths());
        assertEquals(4, o.requests);
        assertTrue(o.found.contains(ORIGIN + "/accounts"));
        assertFalse(o.found.contains(ORIGIN + "/about"), "a 404 is not something the site map gains");
    }

    @Test
    void linksThatEndTheSessionOrLookLikeAnActionAreNeverRequested() throws Exception {
        List<String> risky = Arrays.asList("/logout", "/Account/Delete?id=1", "/transfer?to=9&amount=10",
                "/cards/7001/cancel", "/hesap/sil/3", "/cikis", "/items?action=remove", "/settings/reset",
                "/auth/sign-out", "/payments/approve/77", "/%6C%6F%67%6F%75%74");
        List<String> safe = Arrays.asList("/transfers", "/silver-card", "/closet", "/payments");
        List<String> all = new ArrayList<>(risky);
        all.addAll(safe);
        Site site = new Site().page("/", all.toArray(new String[0]));
        SessionCrawler.Outcome o = run(site, 1);

        for (String r : risky) assertFalse(site.paths().contains(r), "requested " + r);
        for (String s : safe) assertTrue(site.paths().contains(s), "did not follow " + s);
        assertEquals(risky.size(), o.skippedRisky);
    }

    @Test
    void onlyGetFormsAreFollowedAndNoFieldIsEverSent() throws Exception {
        Site site = new Site();
        site.pages.put("/", new SessionCrawler.Page(200, "text/html",
                "<form method=\"post\" action=\"/profile/update\"><input name=a></form>"
                        + "<form action=\"/search\"><input name=q value=x></form>"
                        + "<FORM METHOD=GET ACTION='/find'></FORM>", null));
        run(site, 1);

        assertEquals(Arrays.asList("/", "/search", "/find"), site.paths());
    }

    @Test
    void theBudgetIsSplitAcrossIdentitiesAndCapsTheWholeTask() throws Exception {
        List<String> links = new ArrayList<>();
        for (int i = 0; i < 10; i++) links.add("/list?page=" + i);
        for (int i = 0; i < 200; i++) links.add("/p" + i);
        Site site = new Site().page("/", links.toArray(new String[0]));
        SessionCrawler.Outcome o = run(site, 5);

        assertEquals(SessionCrawler.MAX_IDENTITIES, o.identities, "at most three identities walk");
        int per = SessionCrawler.MAX_PAGES / SessionCrawler.MAX_IDENTITIES;
        for (int id = 0; id < SessionCrawler.MAX_IDENTITIES; id++) {
            int n = 0;
            for (String r : site.requests) if (r.startsWith(id + " ")) n++;
            assertEquals(per, n, "identity " + id);
        }
        assertTrue(o.requests <= SessionCrawler.MAX_PAGES);
        int listed = 0;
        for (String r : site.requests) if (r.startsWith("0 /list?")) listed++;
        assertEquals(SessionCrawler.MAX_QUERY_VARIANTS, listed, "query variants of one path are capped");
    }

    @Test
    void eachIdentityWalksWithItsOwnSessionSoRoleOnlyPagesAreFound() throws Exception {
        Site site = new Site().page("/", "/me");
        site.adminPages.put("/", html("/me", "/admin/customers"));
        site.page("/admin/customers");
        run(site, 2);

        assertTrue(site.requests.contains("1 /admin/customers"));
        assertFalse(site.requests.contains("0 /admin/customers"), "identity 0 was never shown that link");
    }

    @Test
    void scriptsAreFetchedOnceForTheWholeTaskAndNeverParsedForLinks() throws Exception {
        Site site = new Site();
        site.pages.put("/", new SessionCrawler.Page(200, "text/html",
                "<script src=\"/static/app.js\"></script><script src=\"https://cdn.other.test/x.js\"></script>", null));
        site.pages.put("/static/app.js", new SessionCrawler.Page(200, "application/javascript",
                "var t='<a href=\"/hidden\">';", null));
        SessionCrawler.Outcome o = run(site, 2);

        assertEquals(1, Collections.frequency(site.paths(), "/static/app.js"));
        assertFalse(site.paths().contains("/hidden"));
        assertFalse(site.paths().contains("/x.js"));
        assertEquals(1, o.scripts);
    }

    @Test
    void redirectsAreFollowedOnlyOnTheSameOrigin() throws Exception {
        Site site = new Site();
        site.pages.put("/", new SessionCrawler.Page(302, "", "", "/home"));
        site.pages.put("/home", new SessionCrawler.Page(302, "", "", "http://evil.test/steal"));
        run(site, 1);

        assertEquals(Arrays.asList("/", "/home"), site.paths());
    }

    @Test
    void linksDeeperThanTheLimitAreNotFollowed() throws Exception {
        Site site = new Site().page("/", "/d1").page("/d1", "/d2").page("/d2", "/d3").page("/d3", "/d4");
        run(site, 1);

        assertTrue(site.paths().contains("/d3"));
        assertFalse(site.paths().contains("/d4"));
    }

    @Test
    void stopEndsTheWalk() throws Exception {
        Site site = new Site().page("/", "/a", "/b", "/c", "/d");
        int[] calls = {0};
        SessionCrawler.Outcome o = SessionCrawler.crawl(u(ORIGIN + "/"), Collections.singletonList(u(ORIGIN + "/")),
                1, site, () -> ++calls[0] > 2);

        assertTrue(o.stopped);
        assertEquals(2, site.requests.size());
    }

    @Test
    void requestsThatCannotBeSentEndTheWalkInsteadOfTryingEveryLink() throws Exception {
        int[] asked = {0};
        SessionCrawler.Outcome o = SessionCrawler.crawl(u(ORIGIN + "/"),
                Arrays.asList(u(ORIGIN + "/"), u(ORIGIN + "/a"), u(ORIGIN + "/b"), u(ORIGIN + "/c"),
                        u(ORIGIN + "/d"), u(ORIGIN + "/e"), u(ORIGIN + "/f")),
                3, (url, id) -> {
                    asked[0]++;
                    return null; // out of scope, guard refused, or the WAF breaker is open
                }, () -> false);

        assertEquals(0, o.requests);
        assertEquals(SessionCrawler.MAX_CONSECUTIVE_UNSENT, asked[0]);
    }

    @Test
    void aHostilePageCannotMakeTheParserSlow() throws Exception {
        URL base = u(ORIGIN + "/");
        StringBuilder lts = new StringBuilder();
        for (int i = 0; i < SessionCrawler.MAX_PARSE_CHARS; i++) lts.append('<');
        StringBuilder longTag = new StringBuilder("<a href=\"/x\" ");
        for (int i = 0; i < SessionCrawler.MAX_PARSE_CHARS; i++) longTag.append('y');
        String a = lts.toString();
        String b = longTag.toString();

        assertTimeoutPreemptively(Duration.ofSeconds(3), () -> {
            assertTrue(SessionCrawler.extractLinks(a, base).isEmpty());
            assertTrue(SessionCrawler.extractLinks(b, base).isEmpty(), "an unterminated giant tag is skipped");
        });
    }

    @Test
    void anotherHostOfTheSameSiteIsNotedAndNeverRequested() throws Exception {
        Site site = new Site().page("/", "https://app.shop.test/events", "https://app.shop.test/login?token=abc", "https://stranger.test/", "/a");
        SessionCrawler.Outcome o = SessionCrawler.crawl(u("https://shop.test/"), Collections.singletonList(u("https://shop.test/")), 1, site, () -> false);
        assertEquals(Collections.singletonMap("app.shop.test", "https://app.shop.test/login"), o.related, "the sign-in page, without its query");
        assertEquals(java.util.Arrays.asList("/", "/a"), site.paths());
    }

    @Test
    void hostsUnderASharedSuffixAreStrangers() {
        assertTrue(SessionCrawler.sameSite("app.shop.com.tr", "shop.com.tr"));
        assertTrue(SessionCrawler.sameSite("app.shop.test", "api.shop.test"));
        assertFalse(SessionCrawler.sameSite("shop.com.tr", "bank.com.tr"));
        assertFalse(SessionCrawler.sameSite("shop.co.uk", "bank.co.uk"));
        assertFalse(SessionCrawler.sameSite("10.0.0.1", "10.0.0.2"));
        assertFalse(SessionCrawler.sameSite("shop.test", "shop.test"));
        assertFalse(SessionCrawler.sameSite("localhost", "app.localhost"));
    }
}
