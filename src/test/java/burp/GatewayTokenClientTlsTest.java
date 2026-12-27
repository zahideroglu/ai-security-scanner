package burp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The gateway client sends a user name, a password and a client secret. A server whose certificate does not check
 * out must not receive any of it. The key pair is made for each run, so no private key lives in the repo.
 */
class GatewayTokenClientTlsTest {

    @TempDir
    static Path dir;
    private static HttpsServer server;
    private static final AtomicInteger requests = new AtomicInteger();

    @BeforeAll
    static void startServerWithUntrustedCertificate() throws Exception {
        File store = dir.resolve("server.p12").toFile();
        String storePass = "test-only-store";
        Process p = new ProcessBuilder(System.getProperty("java.home") + "/bin/keytool", "-genkeypair",
                "-alias", "s", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-storetype", "PKCS12",
                "-dname", "CN=localhost", "-ext", "san=dns:localhost,ip:127.0.0.1",
                "-keystore", store.getPath(), "-storepass", storePass)
                .redirectErrorStream(true).redirectOutput(dir.resolve("keytool.log").toFile()).start();
        assertTrue(p.waitFor(60, TimeUnit.SECONDS), "keytool finished");
        assertEquals(0, p.exitValue(), "keytool made the key pair");

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.toPath())) {
            ks.load(in, storePass.toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, storePass.toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);

        server = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ctx));
        server.createContext("/token", ex -> answer(ex, "{\"access_token\":\"t\"}"));
        server.createContext("/chat", ex -> answer(ex,
                "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"hi\"}}]}"));
        server.start();
    }

    @AfterAll
    static void stopServer() {
        if (server != null) server.stop(0);
    }

    @BeforeEach
    void reset() {
        requests.set(0);
    }

    private static void answer(HttpExchange ex, String json) throws IOException {
        requests.incrementAndGet();
        try (InputStream in = ex.getRequestBody()) {
            while (in.read() >= 0) { /* drain */ }
        }
        byte[] b = json.getBytes("UTF-8");
        ex.sendResponseHeaders(200, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    private static GatewayTokenClient client(boolean allowInsecureSsl) {
        String base = "https://localhost:" + server.getAddress().getPort();
        return new GatewayTokenClient(base + "/token", base + "/chat", "u", "p", "c", "s", "subj", 5, allowInsecureSsl);
    }

    @Test
    void anUntrustedCertificateIsRefusedAndNoCredentialLeaves() {
        SSLException e = assertThrows(SSLException.class, () -> client(false).chatCompletion(
                Collections.singletonList(new AiApiClient.Message("user", "hello"))));
        assertEquals(0, requests.get(), "the server must not have received a request");
        assertTrue(e.getMessage().contains("localhost"), e.getMessage());
        assertTrue(e.getMessage().contains("cacerts"), "says where the CA belongs: " + e.getMessage());
    }

    @Test
    void testConnectionReportsTheCertificateInsteadOfSuccess() {
        AiApiClient.ConnectionTestResult r = client(false).testConnectionDetailed();
        assertFalse(r.success);
        assertEquals("SSL/TLS error", r.message);
        assertTrue(r.errorDetails.contains("cacerts"), r.errorDetails);
        assertFalse(client(false).testConnection());
        assertEquals(0, requests.get());
    }

    @Test
    void onlyTheExplicitOptInSkipsVerification() {
        AiApiClient.ConnectionTestResult r = client(true).testConnectionDetailed();
        assertTrue(r.success, r.message + " " + r.errorDetails);
        assertTrue(requests.get() > 0, "the requests reached the server");
    }

    @Test
    void theOptInIsOffByDefault() {
        assertFalse(Settings.getDefaults().isAllowInsecureSsl());
    }

    @Test
    void otherTlsFailuresKeepTheirOwnMessage() {
        SSLException e = new SSLHandshakeException("Received fatal alert: protocol_version");
        assertSame(e, GatewayTokenClient.certificateProblem("gw.example", e));
    }
}
