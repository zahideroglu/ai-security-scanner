package burp.playbook;

import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Scanner;

import static org.junit.jupiter.api.Assertions.*;

class PlaybookLibraryTest {

    @Test
    void everyBundledSkillLoads() {
        PlaybookLibrary lib = PlaybookLibrary.load(null, null);
        assertEquals(PlaybookLibrary.bundledIds().length, lib.size());
        for (String id : PlaybookLibrary.bundledIds()) {
            Playbook p = lib.byId(id);
            assertNotNull(p, id);
            assertFalse(p.title.isEmpty(), id);
            assertFalse(p.markdown.trim().isEmpty(), id);
        }
    }

    @Test
    void newSkillsDeclareWhenTheyRun() {
        PlaybookLibrary lib = PlaybookLibrary.load(null, null);
        assertEquals(new HashSet<>(Arrays.asList("url-param")), lib.byId("ssrf").when);
        assertEquals(new HashSet<>(Arrays.asList("graphql")), lib.byId("graphql").when);
        assertEquals(new HashSet<>(Arrays.asList("oauth")), lib.byId("oauth").when);
        assertEquals(new HashSet<>(Arrays.asList("multipart")), lib.byId("file-upload").when);
        assertEquals(new HashSet<>(Arrays.asList("write")), lib.byId("race-condition").when);
    }

    @Test
    void whenLineIsParsedLowercaseAndSplit() {
        Playbook p = Playbook.parse("x", "---\nid: x\ntitle: X\nwhen: JWT,  Body write\n---\nbody");
        assertEquals(new HashSet<>(Arrays.asList("jwt", "body", "write")), p.when);
        Playbook none = Playbook.parse("y", "---\nid: y\ntitle: Y\n---\nbody");
        assertTrue(none.when.isEmpty());
    }

    @Test
    void exampleSkillTemplateIsAValidSkill() throws Exception {
        try (InputStream is = PlaybookLibraryTest.class.getResourceAsStream("/skill-template.md")) {
            assertNotNull(is, "template must ship in the jar");
            String raw = new Scanner(is, StandardCharsets.UTF_8.name()).useDelimiter("\\A").next();
            Playbook p = Playbook.parse("my-skill", raw);
            assertEquals("my-skill", p.id);
            assertEquals(new HashSet<>(Arrays.asList("body", "econ")), p.when);
        }
    }
}
