package burp.chat;

import burp.AiApiClient;
import burp.chat.ChatTool.Risk;
import burp.engine.AgentControl;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.*;

class ConversationTest {

    /** Answers from a script; every prompt it saw is kept. */
    private static final class Script implements ChatModel {
        final BlockingQueue<Object> replies = new LinkedBlockingQueue<>();
        final List<List<AiApiClient.Message>> prompts = Collections.synchronizedList(new ArrayList<>());
        Script then(Object... r) { replies.addAll(Arrays.asList(r)); return this; }
        @Override public String reply(List<AiApiClient.Message> t) throws Exception {
            prompts.add(t);
            Object r = replies.take(); // an empty script is a model that is still thinking
            if (r instanceof Exception) throw (Exception) r;
            return (String) r;
        }
        String lastUser() { List<AiApiClient.Message> p = prompts.get(prompts.size() - 1); return p.get(p.size() - 1).getContent(); }
    }

    private static final class Tool implements ChatTool {
        final Risk risk;
        final AtomicInteger runs = new AtomicInteger();
        String refuse;
        Tool(Risk risk) { this.risk = risk; }
        @Override public String name() { return "probe"; }
        @Override public String usage() { return "probe"; }
        @Override public Call prepare(JSONObject a) throws Refused {
            if (refuse != null) throw new Refused(refuse);
            return new Call() {
                @Override public Risk risk() { return risk; }
                @Override public String title() { return "GET /x as ayse@bank.test"; }
                @Override public String logged() { return "GET /x"; }
                @Override public String preview() { return "GET /x HTTP/1.1"; }
                @Override public Result run(Progress p) { runs.incrementAndGet(); return Result.exchange("status 200", "200", "r1", new byte[]{1}, new byte[]{2}); }
            };
        }
    }

    private static Conversation talk(ChatModel m, ChatTool tool) {
        return new Conversation(m, new Conversation.Env() {
            @Override public String systemPrompt(Conversation c) { return "SYSTEM"; }
            @Override public List<ChatTool> tools(Conversation c) { return Collections.singletonList(tool); }
            @Override public AgentControl.ToolPolicy policy(String t) { return AgentControl.ToolPolicy.MODE; }
            @Override public String skill(String n) { return n.equals("api-security") ? "SKILL TEXT" : null; }
        }, 20_000, 30);
    }

    private static void until(BooleanSupplier c) {
        long end = System.currentTimeMillis() + 5000;
        while (!c.getAsBoolean()) {
            if (System.currentTimeMillis() > end) fail("timed out");
            try { Thread.sleep(5); } catch (InterruptedException e) { throw new RuntimeException(e); }
        }
    }
    private static void idle(Conversation c) { until(() -> c.state() == Conversation.State.IDLE); }
    private static Entry waiting(Conversation c) {
        until(() -> c.state() == Conversation.State.WAITING);
        for (Entry e : c.entries()) if (e.state == Entry.State.WAITING) return e;
        throw new AssertionError("no open approval");
    }
    private static Entry last(Conversation c) { List<Entry> l = c.entries(); return l.get(l.size() - 1); }
    private static final String CALL = "{\"say\":\"deniyorum\",\"calls\":[{\"tool\":\"probe\",\"args\":{}}]}";

    @Test void aToolResultGoesBackToTheModelAndTheAnswerEndsTheTurn() {
        Script m = new Script().then(CALL, "bitti");
        Tool t = new Tool(Risk.READ);
        Conversation c = talk(m, t);
        c.submit("bak");
        idle(c);
        assertEquals(1, t.runs.get());
        assertTrue(m.lastUser().contains("status 200"));
        assertEquals("bitti", last(c).text);
        assertEquals("bak", c.title());
    }

    @Test void theTaskIsAConversationTheNextMessageSeesTheEarlierOnes() {
        Script m = new Script().then("bir", "iki");
        Conversation c = talk(m, new Tool(Risk.NONE));
        c.submit("ilk"); idle(c);
        c.submit("ikinci"); idle(c);
        assertEquals(4, m.prompts.get(1).size()); // system, ilk, bir, ikinci
    }

    @Test void theHostTheUserNamesIsTheTargetUnlessTheyChoseOne() {
        Conversation c = talk(new Script().then("bir", "iki", "üç"), new Tool(Risk.NONE));
        c.suggestTarget("newest.test");
        assertEquals("newest.test", c.target());
        c.setTestEnv(true);
        c.submit("magaza.app'i test et"); idle(c);
        assertEquals("magaza.app", c.target());
        assertFalse(c.isTestEnv(), "that was said about the other host");
        c.submit("bir de other.test var"); idle(c);
        assertEquals("magaza.app", c.target(), "a later mention does not move the task");

        Conversation picked = talk(new Script().then("bir"), new Tool(Risk.NONE));
        picked.setTarget("chosen.test");
        picked.submit("magaza.app ile karşılaştır"); idle(picked);
        assertEquals("chosen.test", picked.target());

        Conversation begun = talk(new Script().then("bir"), new Tool(Risk.NONE));
        begun.submit("merhaba"); idle(begun);
        begun.suggestTarget("newest.test");
        assertEquals("", begun.target());
    }

    @Test void onlyAHostIsReadAsAHost() {
        assertEquals("magaza.app", NamedHost.in("magaza.app test et"));
        assertEquals("magaza.app", NamedHost.in("Şunu tara: https://magaza.app/giris?x=1."));
        assertEquals("bank.test:8443", NamedHost.in("(bank.test:8443) bak"));
        assertEquals("10.0.0.5", NamedHost.in("10.0.0.5 adresi"));
        assertEquals("localhost:3000", NamedHost.in("localhost:3000 dene"));
        for (String s : new String[]{null, "", "giriş akışını test et.sonra raporla", "app.js ve README.md oku", "v2.2 sürümü", "/api/users.json",
                "a@bank.test hesabı", "@a1 isteğini incele", "javascript:alert(1)"}) {
            assertNull(NamedHost.in(s), s);
        }
    }

    @Test void messagesWrittenMeanwhileRunInOrder() {
        Script m = new Script();
        Conversation c = talk(m, new Tool(Risk.NONE));
        c.submit("1");
        c.submit("2");
        c.submit("3");
        until(() -> m.prompts.size() == 1);
        assertEquals(2, c.queued().size());
        m.then("a", "b", "c");
        idle(c);
        List<String> user = new ArrayList<>();
        for (Entry e : c.entries()) if (e.kind == Entry.Kind.USER) user.add(e.text);
        assertEquals(Arrays.asList("1", "2", "3"), user);
    }

    @Test void runNowEndsTheTurnAndTakesThatMessage() {
        Script m = new Script();
        Conversation c = talk(m, new Tool(Risk.NONE));
        c.submit("1");
        c.submit("2");
        c.submit("3");
        until(() -> m.prompts.size() == 1);
        c.runNow(c.queued().get(1).id);
        until(() -> m.prompts.size() == 2);
        assertTrue(m.lastUser().endsWith("3"));
        assertEquals(1, c.queued().size());
        c.close();
    }

    @Test void stopHoldsTheQueueAndTheTaskCanGoOn() {
        Script m = new Script();
        Conversation c = talk(m, new Tool(Risk.NONE));
        c.submit("1");
        c.submit("2");
        until(() -> m.prompts.size() == 1);
        c.stop();
        idle(c);
        assertTrue(c.isQueueHeld());
        assertEquals(1, m.prompts.size());
        m.then("devam");
        c.submit("sürdür");
        idle(c);
        assertEquals("devam", last(c).text);
        assertEquals(1, c.queued().size(), "the held message is still not sent");
    }

    @Test void nothingRunsUntilTheUserApproves() {
        Script m = new Script().then(CALL, "tamam");
        Tool t = new Tool(Risk.WRITE);
        Conversation c = talk(m, t);
        c.submit("yaz");
        Entry a = waiting(c);
        assertEquals("GET /x HTTP/1.1", a.detail);
        assertEquals(0, t.runs.get());
        c.answer(a.id + 100, Conversation.Choice.APPROVE, null); // not the open one
        assertEquals(0, t.runs.get());
        c.answer(a.id, Conversation.Choice.APPROVE, null);
        idle(c);
        assertEquals(1, t.runs.get());
    }

    @Test void rejectAndRedirectReachTheModelAndNothingIsSent() {
        Script m = new Script().then(CALL, CALL.replace("{}}", "{\"x\":1}}"), "peki", "peki");
        Tool t = new Tool(Risk.SCAN);
        Conversation c = talk(m, t);
        c.submit("tara");
        c.answer(waiting(c).id, Conversation.Choice.REDIRECT, "yalnız /api altına bak");
        until(() -> m.prompts.size() == 2);
        assertTrue(m.lastUser().contains("yalnız /api altına bak"));
        c.answer(waiting(c).id, Conversation.Choice.REJECT, null);
        idle(c);
        assertTrue(m.prompts.get(2).get(m.prompts.get(2).size() - 1).getContent().contains("rejected this call"));
        assertEquals(0, t.runs.get());
    }

    @Test void approvalForTheTaskIsRememberedButNeverForAWriteOutsideATestEnvironment() {
        Script m = new Script().then(CALL, CALL, "ok");
        Tool scan = new Tool(Risk.SCAN);
        Conversation c = talk(m, scan);
        c.submit("tara");
        c.answer(waiting(c).id, Conversation.Choice.APPROVE_TASK, null);
        idle(c);
        assertEquals(2, scan.runs.get());

        Script m2 = new Script().then(CALL, CALL, "ok", "ok");
        Tool write = new Tool(Risk.WRITE);
        Conversation w = talk(m2, write);
        w.setMode(AgentControl.Mode.AUTONOMOUS);
        w.submit("yaz");
        Entry first = waiting(w);
        assertFalse(first.rememberable);
        w.answer(first.id, Conversation.Choice.APPROVE_TASK, null);
        until(() -> write.runs.get() == 1);
        w.answer(waiting(w).id, Conversation.Choice.REJECT, null);
        idle(w);
        assertEquals(1, write.runs.get());
    }

    @Test void stopWhileWaitingCancelsTheApproval() {
        Script m = new Script().then(CALL);
        Tool t = new Tool(Risk.WRITE);
        Conversation c = talk(m, t);
        c.submit("yaz");
        long id = waiting(c).id;
        c.stop();
        idle(c);
        c.answer(id, Conversation.Choice.APPROVE, null);
        assertEquals(0, t.runs.get());
        for (Entry e : c.entries()) assertNotEquals(Entry.State.WAITING, e.state);
    }

    @Test void aGoalNeedsAResultAToolReturned() {
        String done = "{\"status\":\"achieved\",\"evidence\":[\"r1\"],\"reason\":\"kanıt r1\"}";
        Script m = new Script().then("bence oldu", done, CALL, "şimdi oldu", done);
        Tool t = new Tool(Risk.READ);
        Conversation c = talk(m, t);
        c.submit("/goal BOLA var mı kanıtla");
        idle(c);
        assertEquals(1, t.runs.get(), "the first claim named a result no tool had returned");
        assertEquals("", c.goal());
        assertEquals(Entry.State.OK, last(c).state);
    }

    @Test void anotherTargetTakesNothingAlongThatWasAllowedForTheOldOne() {
        Script m = new Script().then(CALL, "ok", CALL, "ok");
        Conversation c = talk(m, new Tool(Risk.SCAN));
        c.setTarget("a.test");
        c.setTestEnv(true);
        c.submit("tara");
        c.answer(waiting(c).id, Conversation.Choice.APPROVE_TASK, null);
        idle(c);
        c.setTarget("b.test");
        assertFalse(c.isTestEnv());
        c.submit("bunu da");
        waiting(c); // asked again
        c.close();
    }

    @Test void aGoalWithoutToolUseStalls() {
        Script m = new Script();
        for (int i = 0; i < 6; i++) m.then("düşünüyorum", "{\"status\":\"continue\"}");
        Conversation c = talk(m, new Tool(Risk.READ));
        c.submit("/goal x");
        idle(c);
        assertEquals(Entry.State.FAILED, last(c).state);
        assertEquals("x", c.goal());
    }

    @Test void aFailingModelIsShownAndTheTaskStaysUsable() {
        Script m = new Script().then(new java.io.IOException("bağlantı yok"), "geldim");
        Conversation c = talk(m, new Tool(Risk.NONE));
        c.submit("a"); idle(c);
        assertTrue(c.isLastTurnFailed());
        assertTrue(last(c).text.contains("bağlantı yok"));
        c.submit("b"); idle(c);
        assertFalse(c.isLastTurnFailed());
        assertEquals("geldim", last(c).text);
    }

    @Test void refusedUnknownAndRepeatedCallsAreToldNotRun() {
        Tool t = new Tool(Risk.READ);
        t.refuse = "kapsam dışı";
        Script m = new Script().then(CALL, "{\"calls\":[{\"tool\":\"rm\"}]}", "ok", "ok");
        Conversation c = talk(m, t);
        c.submit("a"); idle(c);
        assertEquals(0, t.runs.get());
        assertTrue(m.prompts.get(2).get(m.prompts.get(2).size() - 1).getContent().contains("unknown tool"));

        Tool r = new Tool(Risk.READ);
        Script m2 = new Script().then(CALL, CALL, CALL, CALL, "ok", "ok");
        Conversation c2 = talk(m2, r);
        c2.submit("a"); idle(c2);
        assertEquals(3, r.runs.get());
    }

    @Test void doneIsNotAcceptedRightAfterARefusal() {
        Tool t = new Tool(Risk.READ);
        t.refuse = "kapsam dışı";
        Script m = new Script().then(CALL, "tamamladım", "yapılamadı: kapsam dışı");
        Conversation c = talk(m, t);
        c.submit("a"); idle(c);
        assertTrue(m.lastUser().contains("NOT been done"));
        assertEquals("yapılamadı: kapsam dışı", last(c).text);
        for (Entry e : c.entries()) assertNotEquals("tamamladım", e.text);
    }

    @Test void theUsersNoIsNotSomethingToFix() {
        Script m = new Script().then(CALL, "peki");
        Conversation c = talk(m, new Tool(Risk.WRITE));
        c.submit("yaz");
        c.answer(waiting(c).id, Conversation.Choice.REJECT, null);
        idle(c);
        assertEquals(2, m.prompts.size());
        assertEquals("peki", last(c).text);
    }

    @Test void askingAgainForAKnownResultRunsNothingAndEndsTheLoop() {
        Script m = new Script().then(CALL, CALL, CALL, CALL, CALL, "ok");
        Tool look = new Tool(Risk.NONE);
        Conversation c = talk(m, look);
        c.submit("a"); idle(c);
        assertEquals(1, look.runs.get());
        assertTrue(c.isLastTurnFailed());
        assertEquals(5, m.prompts.size());
    }

    @Test void aSkillIsLoadedByItsSlashNameAndAnUnknownOneCallsNoModel() {
        Script m = new Script().then("ok");
        Conversation c = talk(m, new Tool(Risk.NONE));
        c.submit("/nosuch x"); idle(c);
        assertEquals(0, m.prompts.size());
        c.submit("/api-security sipariş uçları"); idle(c);
        assertTrue(m.lastUser().contains("SKILL TEXT") && m.lastUser().contains("sipariş uçları"));
    }

    @Test void theModelNeverSeesMoreThanTheContextAllows() {
        Script m = new Script();
        Conversation c = talk(m, new Tool(Risk.NONE));
        char[] big = new char[6000];
        Arrays.fill(big, 'x');
        for (int i = 0; i < 6; i++) { m.then("cevap " + i); c.submit(new String(big) + i); idle(c); }
        int n = 0;
        for (AiApiClient.Message x : m.prompts.get(5)) n += x.getContent().length();
        assertTrue(n <= 21_000, "was " + n);
        assertTrue(m.lastUser().endsWith("5"));
    }

    /** A look-up with an argument, that finds nothing unless told otherwise. */
    private static final class Search implements ChatTool {
        final boolean finds;
        final AtomicInteger runs = new AtomicInteger();
        Search(boolean finds) { this.finds = finds; }
        @Override public String name() { return "probe"; }
        @Override public String usage() { return "probe"; }
        @Override public Call prepare(JSONObject a) {
            return new Call() {
                @Override public Risk risk() { return Risk.NONE; }
                @Override public String title() { return "search " + a.opt("q"); }
                @Override public String preview() { return ""; }
                @Override public Result run(Progress p) {
                    runs.incrementAndGet();
                    return finds ? Result.text("found " + a.opt("q"), "1") : Result.nothing("nothing matches", "yok");
                }
            };
        }
    }
    private static String search(int q) { return "{\"say\":\"\",\"calls\":[{\"tool\":\"probe\",\"args\":{\"q\":" + q + "}}]}"; }
    private static boolean told(Script m, String part) {
        for (List<AiApiClient.Message> p : m.prompts) for (AiApiClient.Message x : p) if (x.getContent().contains(part)) return true;
        return false;
    }

    @Test void aPromiseIsNotAnAnswer() {
        Script m = new Script().then("Tespit edilen endpointleri sıralıyorum.", "1. /api/orders");
        Conversation c = talk(m, new Tool(Risk.NONE));
        c.submit("endpointleri sırala"); idle(c);
        assertEquals(2, m.prompts.size());
        assertEquals("1. /api/orders", last(c).text);
        for (Entry e : c.entries()) assertFalse(e.text.contains("sıralıyorum"), e.text);

        Script stubborn = new Script().then("Listeliyorum.", "Şimdi listeliyorum.");
        Conversation s = talk(stubborn, new Tool(Risk.NONE));
        s.submit("listele"); idle(s);
        assertEquals(2, stubborn.prompts.size(), "it is asked once, not for ever");
        assertEquals("Şimdi listeliyorum.", last(s).text);
    }

    @Test void onlyAnAnnouncementIsReadAsOne() {
        for (String s : new String[]{"Endpointleri sıralıyorum.", "Şimdi /faq/ adresine bakacağım", "Tamam. Kontrol edeceğim…", "Let me check the login.",
                "Done with that. I'll open the page now.", "Endpointler:",
                "Giriş sayfası çekildi. Artık test etmeye devam edebiliriz."}) assertTrue(Conversation.announces(s), s);
        for (String s : new String[]{"", "bitti", "İki hesap bilgisi bekliyorum.", "Bir açık görmüyorum.", "app.magaza.app adresini açmanı öneriyorum.",
                "Devam edeyim mi?", "Taramayı başlatacağım, onaylıyor musun?", "Buldum:\n- /api/orders\nDevamına bakacağım", "I found two endpoints.",
                "Bu uçta yetki kontrolü yok.", "Let me know which account to use.", "I'll wait for your answer.", "Cevabını bekleyeceğim.",
                "İsterseniz yetki testine geçebiliriz.", "Hangi hesabı kullanayım? Ona göre ilerleyeceğim.", "İki hesap verirsen yetkileri test edeceğim."}) assertFalse(Conversation.announces(s), s);
    }

    @Test void guessingIsNamedAndThenEndedWithWhatIsKnown() {
        Script m = new Script();
        for (int i = 0; i < Conversation.MAX_FRUITLESS; i++) m.then(search(i));
        m.then("Yalnızca ana sayfa görüldü.");
        Search look = new Search(false);
        Conversation c = talk(m, look);
        c.submit("bak"); idle(c);
        assertEquals(Conversation.MAX_FRUITLESS, look.runs.get());
        assertTrue(told(m, "you are guessing"));
        assertTrue(c.entries().stream().anyMatch(e -> e.kind == Entry.Kind.AGENT && e.text.equals("Yalnızca ana sayfa görüldü.")));
        assertEquals(Entry.Kind.NOTICE, last(c).kind);
        assertEquals(Conversation.End.STUCK, c.run().end, "cut off is not done");
        m.then("tamam"); c.submit("devam et"); idle(c);
        assertEquals(Conversation.End.DONE, c.run().end);

        Script ok = new Script();
        for (int i = 0; i < 8; i++) ok.then(search(i));
        ok.then("bitti");
        Search good = new Search(true);
        Conversation g = talk(ok, good);
        g.submit("bak"); idle(g);
        assertEquals(8, good.runs.get(), "look-ups that find something are not cut off");
        assertFalse(told(ok, "you are guessing"));
        assertTrue(told(ok, "Put all look-ups"), "one at a time is slow, and it is told so");
    }

    @Test void atTheStepLimitTheUserGetsASummaryNotOnlyANotice() {
        Script m = new Script();
        for (int i = 0; i < Conversation.MAX_TURNS; i++) m.then(search(i));
        m.then("Özet: 40 uç görüldü.");
        Conversation c = talk(m, new Search(true));
        c.submit("bak"); idle(c);
        assertEquals(Conversation.End.LIMIT, c.run().end);
        assertTrue(c.entries().stream().anyMatch(e -> e.kind == Entry.Kind.AGENT && e.text.equals("Özet: 40 uç görüldü.")));
    }

    @Test void theRunSaysWhetherItIsUnderWayAndHowItEnded() {
        Script m = new Script();
        Conversation c = talk(m, new Tool(Risk.READ));
        assertNull(c.run());
        c.submit("a");
        until(() -> m.prompts.size() == 1 && c.run().thinkingMs >= 0);
        assertNull(c.run().end);
        m.then(CALL, "bitti"); idle(c);
        assertEquals(Conversation.End.DONE, c.run().end);
        assertEquals(2, c.run().steps);
        assertEquals(-1, c.run().thinkingMs);
        assertTrue(c.run().modelMs <= c.run().elapsedMs);
        m.then(new java.io.IOException("x")); c.submit("b"); idle(c);
        assertEquals(Conversation.End.FAILED, c.run().end);
        c.submit("c"); until(() -> c.run().thinkingMs >= 0);
        c.stop(); idle(c);
        assertEquals(Conversation.End.STOPPED, c.run().end);
    }

    @Test void theLogHasStepsAndTimesButNothingThatWasSaid() {
        List<String> log = new CopyOnWriteArrayList<>();
        Tool t = new Tool(Risk.READ);
        Conversation c = new Conversation(new Script().then(CALL, "gizli cevap", CALL, "olmadı", "olmadı"), new Conversation.Env() {
            @Override public String systemPrompt(Conversation x) { return "SYSTEM"; }
            @Override public List<ChatTool> tools(Conversation x) { return Collections.singletonList(t); }
            @Override public AgentControl.ToolPolicy policy(String n) { return AgentControl.ToolPolicy.MODE; }
            @Override public String skill(String n) { return null; }
            @Override public void log(String line) { log.add(line); }
        }, 20_000, 30);
        c.submit("parolam 1234"); idle(c);
        t.refuse = "no identity called 'mehmet@bank.test'";
        c.submit("b"); idle(c);
        String all = String.join("\n", log);
        assertTrue(all.contains("probe refused"), all);
        assertTrue(all.contains("probe ok") && all.contains("GET /x") && all.contains("DONE: 2 steps"), all);
        for (String s : new String[]{"parolam", "gizli", "deniyorum", "status 200", "ayse", "mehmet"}) assertFalse(all.contains(s), all);
    }

    @Test void onceShortenedTheBeginningStaysTheSameForAWhile() {
        Script m = new Script();
        Conversation c = talk(m, new Tool(Risk.NONE));
        char[] big = new char[1500];
        Arrays.fill(big, 'x');
        int turns = 30, changed = 0;
        for (int i = 0; i < turns; i++) { m.then("cevap " + i); c.submit(new String(big) + i); idle(c); }
        for (int i = 2; i < turns; i++) if (!m.prompts.get(i).get(3).getContent().equals(m.prompts.get(i - 1).get(3).getContent())) changed++; // 1 is the task itself
        assertTrue(changed > 0, "it was never cut, so this shows nothing");
        assertTrue(changed <= 7, "the beginning changed " + changed + " times");
    }
}
