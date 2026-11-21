package burp.report;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;

class ReproBundleTest {

    @Test
    void nonAsciiBodiesSurviveIntoTheExport() {
        byte[] req = ("POST /api/musteri HTTP/1.1\r\nHost: t.example\r\nAccept-Encoding: gzip\r\n"
                + "Content-Type: application/json\r\n\r\n{\"ad\":\"Şükrü Öğüt\"}").getBytes(StandardCharsets.UTF_8);
        ReproStep step = ReproStep.attack(req, null, "t.example", 443, true, "id → 42");

        assertTrue(step.requestText().contains("Şükrü Öğüt"), step.requestText());
        String curl = ReproExporter.toCurl(Collections.singletonList(step));
        assertTrue(curl.contains("Şükrü Öğüt"), curl);
        assertTrue(curl.contains("--compressed"), "a request that asked for gzip must let curl decode it");
        assertFalse(curl.toLowerCase(java.util.Locale.ROOT).contains("-h 'accept-encoding"), curl);
        assertTrue(curl.contains("'https://t.example/api/musteri'"), curl);
    }

    @Test
    void binaryBytesNeverBreakDecoding() {
        byte[] notUtf8 = new byte[]{'G', 'E', 'T', ' ', '/', (byte) 0xFF, (byte) 0xFE, '\r', '\n', '\r', '\n'};
        String text = ReproStep.decode(notUtf8, notUtf8.length);
        assertEquals(notUtf8.length, text.length(), "falls back to a 1:1 byte mapping");
    }
}
