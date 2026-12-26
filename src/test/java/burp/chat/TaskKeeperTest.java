package burp.chat;

import burp.AiApiClient;
import burp.Finding;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.MultiSessionTester;
import burp.Settings;
import burp.engine.AgentControl;
import burp.report.ReproStep;
import burp.spec.SyntheticHttpRequestResponse;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** What comes back after Burp was closed, what must not, and what the disk gets to see. */
class TaskKeeperTest {

    @TempDir Path home;

    private final List<TaskKeeper> open = new ArrayList<>();
    private final List<TaskKeeper.Problem> problems = new CopyOnWriteArrayList<>();
    private final List<String> log = new CopyOnWriteArrayList<>();
    private final BlockingQueue<Object> replies = new LinkedBlockingQueue<>();
    private final List<List<AiApiClient.Message>> prompts = new CopyOnWriteArrayList<>();
    private final AtomicInteger runs = new AtomicInteger();
    private ChatTool.Risk risk = ChatTool.Risk.READ;
    private Finding files;

    @AfterEach void release() { for (TaskKeeper k : open) k.close(Collections.<Conversation>emptyList()); }

    // ------------------------------------------------------------------ helpers

    private static final class Key implements TaskKeeper.Seal {
        final byte[] key = new byte[32];
        Key(int seed) { Arrays.fill(key, (byte) seed); }
        private byte[] run(int mode, byte[] iv, byte[] in, int from) throws Exception {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            return c.doFinal(in, from, in.length - from);
        }
        @Override public byte[] seal(byte[] p) throws Exception {
            byte[] iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            byte[] ct = run(Cipher.ENCRYPT_MODE, iv, p, 0);
            byte[] out = Arrays.copyOf(iv, 12 + ct.length);
            System.arraycopy(ct, 0, out, 12, ct.length);
            return out;
        }
        @Override public byte[] open(byte[] s) throws Exception { return run(Cipher.DECRYPT_MODE, Arrays.copyOf(s, 12), s, 12); }
    }

    private Conversation talk() {
        return new Conversation(t -> {
            prompts.add(t);
            Object r = replies.take();
            if (r instanceof Exception) throw (Exception) r;
            return (String) r;
        }, new Conversation.Env() {
            @Override public String systemPrompt(Conversation c) { return "SYSTEM"; }
            @Override public List<ChatTool> tools(Conversation c) { return Collections.singletonList(tool()); }
            @Override public AgentControl.ToolPolicy policy(String t) { return AgentControl.ToolPolicy.MODE; }
            @Override public String skill(String n) { return null; }
        }, 20_000, 30);
    }

    private ChatTool tool() {
        return new ChatTool() {
            @Override public String name() { return "probe"; }
            @Override public String usage() { return ""; }
            @Override public Call prepare(JSONObject a) {
                return new Call() {
                    @Override public Risk risk() { return risk; }
                    @Override public String title() { return "GET /x"; }
                    @Override public String preview() { return "GET /x HTTP/1.1"; }
                    @Override public Result run(Progress p) {
                        runs.incrementAndGet();
                        return files != null ? Result.filed("filed", "filed", "r1", Collections.singletonList(files))
                                : Result.exchange("status 200", "200", "r1", "GET /x SID-GIZLI".getBytes(), "HTTP/1.1 200 OK".getBytes());
                    }
                };
            }
        };
    }

    private static final String CALL = "{\"say\":\"deniyorum\",\"calls\":[{\"tool\":\"probe\",\"args\":{}}]}";

    private TaskKeeper keeper(TaskKeeper.Seal seal, String project) {
        TaskKeeper k = new TaskKeeper(home.resolve("tasks").toFile(), seal, () -> project, log::add, 10);
        open.add(k);
        return k;
    }

    private List<Conversation> start(TaskKeeper k) throws Exception {
        CompletableFuture<List<Conversation>> got = new CompletableFuture<>();
        k.start(this::talk, got::complete, p -> { if (p != null) problems.add(p); });
        return got.get(10, TimeUnit.SECONDS);
    }

    /** Close Burp and open it again. */
    private List<Conversation> restart(TaskKeeper k, Conversation... c) throws Exception {
        k.close(Arrays.asList(c));
        for (Conversation x : c) x.close();
        return start(keeper(new Key(1), "Acme"));
    }

    private List<Path> stored() throws Exception {
        List<Path> out = new ArrayList<>();
        try (java.util.stream.Stream<Path> s = Files.walk(home)) { s.filter(p -> p.toString().endsWith(".task")).forEach(out::add); }
        return out;
    }

    private static void until(BooleanSupplier c) throws Exception {
        long end = System.currentTimeMillis() + 5000;
        while (!c.getAsBoolean()) {
            if (System.currentTimeMillis() > end) fail("timed out");
            Thread.sleep(5);
        }
    }
    private static void idle(Conversation c) throws Exception { until(() -> c.state() == Conversation.State.IDLE); }

    // ------------------------------------------------------------------ what comes back

    @Test void aTaskCarriesOnWhereItWas() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        assertTrue(start(k).isEmpty());
        Conversation c = talk();
        c.setOnChange(() -> k.changed(c));
        c.setTarget("bank.test");
        c.setMode(AgentControl.Mode.MANUAL);
        c.setMode(AgentControl.Mode.AUTONOMOUS);
        replies.addAll(Arrays.asList(CALL, "bitti"));
        c.submit("siparişlere bak");
        idle(c);
        c.rename("Sipariş işi");
        List<Entry> before = c.entries();

        Conversation d = restart(k, c).get(0);
        assertEquals("Sipariş işi", d.title());
        assertEquals("bank.test", d.target());
        assertEquals(AgentControl.Mode.AUTONOMOUS, d.mode());
        assertEquals(c.updatedAt(), d.updatedAt());
        assertEquals(before.size(), d.entries().size());
        for (int i = 0; i < before.size(); i++) {
            Entry a = before.get(i), b = d.entries().get(i);
            assertEquals(a.id + a.kind.name() + a.state + a.title + a.text + a.at, b.id + b.kind.name() + b.state + b.title + b.text + b.at);
            assertArrayEquals(a.request, b.request);
            assertArrayEquals(a.response, b.response);
        }
        replies.add("devam");
        d.submit("ikinci soru");
        idle(d);
        List<AiApiClient.Message> seen = prompts.get(prompts.size() - 1);
        assertTrue(seen.get(1).getContent().contains("siparişlere bak"));
        assertTrue(seen.toString().length() > 0 && seen.stream().anyMatch(m -> m.getContent().contains("status 200")));
        Set<Long> ids = new HashSet<>();
        for (Entry e : d.entries()) assertTrue(ids.add(e.id), "entry ids stay unique");
    }

    @Test void whatWasAllowedBeforeIsAskedAgain() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        start(k);
        Conversation c = talk();
        c.setTarget("bank.test");
        c.setTestEnv(true);
        risk = ChatTool.Risk.WRITE;
        replies.addAll(Arrays.asList(CALL, "tamam"));
        c.submit("yaz");
        until(() -> c.state() == Conversation.State.WAITING);
        for (Entry e : c.entries()) if (e.state == Entry.State.WAITING) c.answer(e.id, Conversation.Choice.APPROVE_TASK, "");
        idle(c);
        assertEquals(1, runs.get());

        Conversation d = restart(k, c).get(0);
        assertFalse(d.isTestEnv());
        replies.add(CALL);
        d.submit("yine yaz");
        until(() -> d.state() == Conversation.State.WAITING);
        assertEquals(1, runs.get(), "nothing was sent without a new yes");
        d.close();
    }

    @Test void anInterruptedTurnDoesNotRunOnItsOwn() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        start(k);
        Conversation c = talk();
        risk = ChatTool.Risk.WRITE;
        replies.add(CALL);
        c.submit("/goal bütün uçları dene");
        until(() -> c.state() == Conversation.State.WAITING);
        c.submit("sonra şunu yap");

        Conversation d = restart(k, c).get(0);
        assertEquals(Conversation.State.IDLE, d.state());
        assertEquals("bütün uçları dene", d.goal());
        assertEquals("sonra şunu yap", d.queued().get(0).text);
        assertTrue(d.isQueueHeld());
        for (Entry e : d.entries()) assertTrue(e.state != Entry.State.WAITING && e.state != Entry.State.RUNNING);
        assertEquals(burp.i18n.I18n.t("chat.notice.closed"), d.entries().get(d.entries().size() - 1).text);
        Thread.sleep(100);
        assertEquals(0, runs.get());
        assertEquals(1, prompts.size(), "no model call without the user");
        assertTrue(d.transcript().get(d.transcript().size() - 1).getContent().contains("may or may not have reached"));
    }

    @Test void aFindingKeepsWhatMadeItVerifiedOrNot() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        start(k);
        Conversation c = talk();
        files = new Finding("IDOR", "High", 0.7, "başka hesabın verisi", "https://bank.test/a/41", "iban", "etki", "çözüm");
        files.markDeterministicProof();
        files.setOracleVerdict(Finding.OracleVerdict.CONFIRMED);
        files.addVerificationStep("karşılaştırıldı");
        files.setHttpRequest("GET /a/41 HTTP/1.1");
        files.addReproStep(new ReproStep(ReproStep.Role.ATTACK, "41", "GET /a/41".getBytes(), "HTTP/1.1 200 OK".getBytes(), "bank.test", 443, true));
        replies.addAll(Arrays.asList(CALL, "bitti"));
        c.submit("bak");
        idle(c);
        assertFalse(files.isForReview());

        Finding f = null;
        for (Entry e : restart(k, c).get(0).entries()) if (e.finding != null) f = e.finding;
        assertNotNull(f);
        assertFalse(f.isForReview());
        assertEquals(files.getEffectiveSeverity(), f.getEffectiveSeverity());
        assertEquals(files.getAffectedUrl(), f.getAffectedUrl());
        assertEquals(files.getVerificationSteps(), f.getVerificationSteps());
        assertEquals("GET /a/41 HTTP/1.1", f.getHttpRequest());
        assertArrayEquals("GET /a/41".getBytes(), f.getReproSteps().get(0).getRequest());

        f.setNeedsReview(true);
        Blobs b = new Blobs();
        assertTrue(SavedFinding.read(SavedFinding.write(f, b), b).isForReview());
    }

    // ------------------------------------------------------------------ what the disk sees

    @Test void nothingOnDiskIsReadable() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme Bank");
        start(k);
        Conversation c = talk();
        c.setOnChange(() -> k.changed(c));
        replies.addAll(Arrays.asList(CALL, "bitti"));
        c.submit("GIZLI-SORU");
        idle(c);
        until(() -> { try { return stored().size() == 1; } catch (Exception e) { return false; } }); // without closing: a crash loses little
        Path f = stored().get(0);
        String raw = new String(Files.readAllBytes(f), StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("GIZLI"));
        assertFalse(f.toString().contains("Acme"));
        if (f.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(f)));
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(f.getParent())));
        }
        c.close();
    }

    @Test void withoutAKeyNothingIsWritten() throws Exception {
        TaskKeeper k = keeper(new TaskKeeper.Seal() {
            @Override public byte[] seal(byte[] p) { throw new IllegalStateException("no key"); }
            @Override public byte[] open(byte[] p) { throw new IllegalStateException("no key"); }
        }, "Acme");
        assertTrue(start(k).isEmpty());
        Conversation c = talk();
        replies.add("a");
        c.submit("x");
        idle(c);
        k.changed(c);
        k.close(Collections.singletonList(c));
        assertTrue(stored().isEmpty());
        assertEquals(Collections.singletonList(TaskKeeper.Problem.NO_KEY), problems);
    }

    @Test void aChangedOrForeignFileIsNotOpenedAndNotTouched() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        start(k);
        Conversation c = talk(), d = talk();
        replies.addAll(Arrays.asList("a", "b"));
        c.submit("x"); idle(c);
        d.submit("y"); idle(d);
        k.close(Arrays.asList(c, d));
        Path f = stored().get(0);
        byte[] raw = Files.readAllBytes(f);
        raw[raw.length / 2] ^= 1;
        Files.write(f, raw);
        assertEquals(1, start(keeper(new Key(1), "Acme")).size());
        assertEquals(Collections.singletonList(TaskKeeper.Problem.UNREADABLE), problems);
        assertArrayEquals(raw, Files.readAllBytes(f));
    }

    @Test void anotherProjectDoesNotSeeTheTasks() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        start(k);
        Conversation c = talk();
        replies.add("a");
        c.submit("x"); idle(c);
        k.close(Collections.singletonList(c));
        assertTrue(start(keeper(new Key(1), "Başka müşteri")).isEmpty());
        assertEquals(1, start(keeper(new Key(1), "Acme")).size());
    }

    @Test void withoutAProjectNameNothingIsKept() throws Exception {
        TaskKeeper k = keeper(new Key(1), null);
        assertTrue(start(k).isEmpty());
        Conversation c = talk();
        replies.add("a");
        c.submit("x"); idle(c);
        k.close(Collections.singletonList(c));
        assertTrue(stored().isEmpty());
        assertEquals(Collections.singletonList(TaskKeeper.Problem.NO_PROJECT), problems);
    }

    @Test void aSecondBurpLeavesTheOpenTasksAloneButKeepsItsOwn() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        start(k);
        Conversation c = talk(), d = talk();
        replies.addAll(Arrays.asList("a", "b"));
        c.submit("birinci"); idle(c);
        TaskKeeper second = keeper(new Key(1), "Acme");
        assertTrue(start(second).isEmpty());
        assertEquals(Collections.singletonList(TaskKeeper.Problem.IN_USE), problems);
        d.submit("ikinci"); idle(d);
        second.close(Collections.singletonList(d));
        assertEquals(2, restart(k, c).size());
    }

    @Test void aDeletedTaskStaysDeleted() throws Exception {
        TaskKeeper k = keeper(new Key(1), "Acme");
        start(k);
        Conversation c = talk();
        c.setOnChange(() -> k.changed(c));
        replies.add("a");
        c.submit("x"); idle(c);
        until(() -> { try { return stored().size() == 1; } catch (Exception e) { return false; } });
        k.forget(c);
        k.changed(c); // a late change of the closing worker
        assertTrue(restart(k, c).isEmpty());
        assertTrue(stored().isEmpty());
    }

    @Test void onlyOldTasksAreDroppedAndOnlyOurs() throws Exception {
        File dir = new File(home.toFile(), "tasks/abc");
        assertTrue(dir.mkdirs());
        long old = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(TaskKeeper.KEEP_DAYS + 1);
        File stale = new File(dir, "1.task"), fresh = new File(dir, "2.task"), other = new File(dir, "notes.txt");
        for (File f : new File[]{stale, fresh, other}) Files.write(f.toPath(), new byte[]{1});
        assertTrue(stale.setLastModified(old) && other.setLastModified(old));
        assertTrue(fresh.setLastModified(System.currentTimeMillis() - TimeUnit.DAYS.toMillis(TaskKeeper.KEEP_DAYS - 1)));
        start(keeper(new Key(1), "Acme"));
        assertFalse(stale.exists());
        assertTrue(fresh.exists() && other.exists());
    }

    // ------------------------------------------------------------------ the tools' memory

    private static final IHttpService BANK = BurpChatEnv.service("bank.test", 443, true);

    private static IHttpRequestResponse msg(String req, String resp) {
        SyntheticHttpRequestResponse m = new SyntheticHttpRequestResponse(req.getBytes(), BANK);
        if (resp != null) m.setResponse(resp.getBytes());
        return m;
    }

    private BurpChatEnv.Services services(IHttpRequestResponse... history) {
        BurpChatEnv.Services x = new BurpChatEnv.Services();
        x.callbacks = mock(IBurpExtenderCallbacks.class);
        x.helpers = mock(IExtensionHelpers.class);
        x.settings = () -> mock(Settings.class);
        x.sessions = mock(MultiSessionTester.class);
        when(x.callbacks.getProxyHistory()).thenReturn(history);
        return x;
    }

    private static String read(BurpChatEnv env, Conversation c, String id) throws Exception {
        for (ChatTool t : env.tools(c)) {
            if (t.name().equals("read")) return t.prepare(new JSONObject().put("id", id)).run(new ChatTool.Progress() {
                @Override public boolean stopped() { return false; }
                @Override public void note(String l) { }
            }).forModel;
        }
        throw new AssertionError();
    }

    @Test void anOldIdNeverMeansAnotherMessageAfterARestart() throws Exception {
        BurpChatEnv.Services one = services(msg("GET /eski HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\neski"), msg("GET /iki HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\niki"));
        BurpChatEnv env = new BurpChatEnv(one, "t");
        Conversation c = new Conversation(t -> "tamam", env, 20_000, 5);
        assertTrue(read(env, c, "h1").contains("eski"));
        assertEquals("a1", one.attach(msg("GET /ek1 HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nek1")));
        // attached and mentioned, not looked at by a tool yet
        c.submit("@a1 incele");
        idle(c);
        Blobs b = new Blobs();
        JSONObject saved = new JSONObject(c.save(b).toString());

        // Another history: number 1 and 2 are something else now.
        BurpChatEnv.Services two = services(msg("GET /yeni HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nyeni"), msg("GET /yeni2 HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nyeni2"));
        BurpChatEnv env2 = new BurpChatEnv(two, "t");
        Conversation d = new Conversation(t -> "", env2, 20_000, 5);
        d.load(saved, Blobs.read(new JSONObject(b.write().toString())));
        assertTrue(read(env2, d, "h1").contains("eski"));
        assertThrows(ChatTool.Refused.class, () -> read(env2, d, "h2"));
        assertTrue(read(env2, d, "h2_1").contains("yeni"));
        assertTrue(read(env2, d, "a1").contains("ek1"));
        assertEquals("a2", two.attach(msg("GET /ek2 HTTP/1.1\r\n\r\n", null)));
        assertTrue(read(env2, d, "a2").contains("no response"));
    }

    @Test void aMessageThatDoesNotFitIsLeftOutWhole() throws Exception {
        char[] big = new char[Blobs.MAX_ONE + 1];
        Arrays.fill(big, 'x');
        BurpChatEnv.Services one = services(msg("GET /buyuk HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n" + new String(big)));
        BurpChatEnv env = new BurpChatEnv(one, "t");
        Conversation c = new Conversation(t -> "tamam", env, 20_000, 5);
        read(env, c, "h1");
        Blobs b = new Blobs();
        JSONObject saved = c.save(b);
        BurpChatEnv env2 = new BurpChatEnv(services(), "t");
        Conversation d = new Conversation(t -> "", env2, 20_000, 5);
        d.load(saved, b);
        String why = assertThrows(ChatTool.Refused.class, () -> read(env2, d, "h1")).getMessage();
        assertTrue(why.contains("restarted"));
    }
}
