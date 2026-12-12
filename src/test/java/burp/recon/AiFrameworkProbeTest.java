package burp.recon;

import burp.recon.AiFrameworkProbe.Reach;
import burp.scan.KnownExploited;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** The probe must conclude no more than it observed. */
class AiFrameworkProbeTest {

    private static AiFrameworkProbe.Fw fw(String name) {
        for (AiFrameworkProbe.Fw f : AiFrameworkProbe.FRAMEWORKS) if (f.name.equals(name)) return f;
        throw new AssertionError(name);
    }

    @Test
    void aSignatureNeedsAllItsMarkers() {
        AiFrameworkProbe.Sig langflow = fw("Langflow").signatures[0];
        assertTrue(AiFrameworkProbe.matches(langflow, "{\"version\":\"1.0.19\",\"package\":\"langflow\"}"));
        assertFalse(AiFrameworkProbe.matches(langflow, "<html>our blog post about langflow</html>"),
                "the word alone is not the framework");

        AiFrameworkProbe.Sig flowise = fw("Flowise").signatures[0];
        assertTrue(AiFrameworkProbe.matches(flowise, "<html><head><title>flowise - build ai agents</title>"));
        assertFalse(AiFrameworkProbe.matches(flowise, "<script src=\"https://cdn/flowise-embed/web.js\"></script>"),
                "a site that merely embeds the chat widget is not a Flowise server");

        AiFrameworkProbe.Sig langserve = fw("LangServe").signatures[0];
        assertFalse(AiFrameworkProbe.matches(langserve, "<p>we evaluated langserve; see /invoke</p>"));
        assertTrue(AiFrameworkProbe.matches(langserve,
                "{\"paths\":{\"/chain/invoke\":{},\"/chain/batch\":{},\"/chain/stream_log\":{}}}"));
    }

    @Test
    void aBareGetCannotProveAPostOnlyEndpointIsUnprotected() {
        assertEquals(Reach.EXISTS, AiFrameworkProbe.classify(405, false), "405 is produced before any auth runs");
        assertEquals(Reach.GATED, AiFrameworkProbe.classify(401, false));
        assertEquals(Reach.GATED, AiFrameworkProbe.classify(403, false));
        assertEquals(Reach.OPEN, AiFrameworkProbe.classify(200, false));
        assertEquals(Reach.NONE, AiFrameworkProbe.classify(200, true), "a 200 that is just the catch-all shell");
        assertEquals(Reach.HANDLER, AiFrameworkProbe.classify(422, false));
        assertEquals(Reach.NONE, AiFrameworkProbe.classify(404, false));
    }

    @Test
    void severityFollowsTheEvidence() {
        assertEquals("Low", AiFrameworkProbe.severityFor(false, false, Reach.NONE), "presence only");
        assertEquals("Low", AiFrameworkProbe.severityFor(false, false, Reach.GATED));
        assertEquals("Low", AiFrameworkProbe.severityFor(false, false, Reach.EXISTS),
                "an existing route with unknown access is not High");
        assertEquals("Medium", AiFrameworkProbe.severityFor(false, false, Reach.HANDLER));
        assertEquals("Medium", AiFrameworkProbe.severityFor(false, true, Reach.NONE));
        assertEquals("High", AiFrameworkProbe.severityFor(false, false, Reach.OPEN));
        assertEquals("High", AiFrameworkProbe.severityFor(true, false, Reach.NONE),
                "a version confirmed affected by a KEV-listed vulnerability");
    }

    @Test
    void aVulnerabilityAppliesOnlyToAnAffectedVersion() {
        AiFrameworkProbe.Vuln langflowRce = fw("Langflow").vulns[0];
        assertEquals("CVE-2025-3248", langflowRce.cve);
        assertTrue(langflowRce.affects("1.2.0"));
        assertTrue(langflowRce.affects("1.0.19"));
        assertFalse(langflowRce.affects("1.3.0"), "fixed in 1.3.0");
        assertFalse(langflowRce.affects("1.10.2"), "1.10 is newer than 1.3, not older");
        assertFalse(langflowRce.affects(null), "an unknown version is never 'affected'");

        AiFrameworkProbe.Vuln flowiseRead = fw("Flowise").vulns[0];
        assertTrue(flowiseRead.affects("1.4.3"), "affected through 1.4.3 inclusive");
        assertFalse(flowiseRead.affects("1.4.4"));
    }

    @Test
    void versionParsingAndOrdering() {
        assertEquals("1.0.19", AiFrameworkProbe.parseVersion("{\"version\":\"1.0.19\",\"package\":\"langflow\"}"));
        assertEquals("2.1.0", AiFrameworkProbe.parseVersion("{ \"version\" : \"v2.1.0\" }"));
        assertNull(AiFrameworkProbe.parseVersion("<html>no version here</html>"));
        assertTrue(AiFrameworkProbe.compareVersions("1.9.3", "1.10.0") < 0);
        assertEquals(0, AiFrameworkProbe.compareVersions("1.3", "1.3.0"));
        assertTrue(AiFrameworkProbe.compareVersions("2.0.0", "1.99.99") > 0);
    }

    @Test
    void onlyVerifiedKevEntriesAreCalledKnownExploited() {
        assertTrue(KnownExploited.isKev("CVE-2025-3248"));
        assertEquals("2025-05-05", KnownExploited.kevDateAdded("cve-2025-3248"));
        assertTrue(KnownExploited.isKev("CVE-2021-44228"));
        // exist as CVEs, but are NOT in the KEV catalog — must never be labelled "actively exploited"
        assertFalse(KnownExploited.isKev("CVE-2024-36420"));
        assertFalse(KnownExploited.isKev("CVE-2026-0768"));
        assertFalse(KnownExploited.isKev("CVE-2026-33497"));
        assertEquals(java.util.Arrays.asList("CVE-2025-3248"),
                KnownExploited.matched("see CVE-2025-3248 and CVE-2026-33497"));
    }
}
