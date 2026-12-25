package burp.ambient;

import burp.engine.DetectionStage;
import burp.engine.StageListener;
import burp.engine.StageResult;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

/** A paused background hunter must hold back the hunt that is already running, not only the next one. */
class YieldingListenerTest {

    /** Records what reaches the run view. */
    private static final class Recorder implements StageListener {
        final List<String> calls = new ArrayList<>();
        boolean aborted;
        @Override public void onStageStart(DetectionStage stage) { calls.add("start"); }
        @Override public void onStageProgress(DetectionStage stage, String message) { calls.add("progress:" + message); }
        @Override public void onStageComplete(DetectionStage stage, StageResult result) { calls.add("complete"); }
        @Override public boolean isAborted() { return aborted; }
        @Override public void siteLog(String line) { calls.add("log:" + line); }
        @Override public int onTestStarted2(String d, String l, String t, String p) { calls.add("test:" + d); return 7; }
    }

    @Test
    void whileTheHunterWaitsARunningHuntIsToldToStop() {
        AtomicBoolean waiting = new AtomicBoolean(false);
        YieldingListener l = new YieldingListener(new Recorder(), waiting::get);

        assertFalse(l.isAborted(), "a hunter that is not waiting lets the hunt run");
        assertFalse(l.yielded());

        waiting.set(true);
        assertTrue(l.isAborted(), "the engine polls this between requests: it must see the pause");
        assertTrue(l.yielded(), "the hunter must know the hunt was cut short, so it does not count as tested");
    }

    @Test
    void aHuntThatWasNeverInterruptedIsNotReportedAsCutShort() {
        AtomicBoolean waiting = new AtomicBoolean(false);
        YieldingListener l = new YieldingListener(new Recorder(), waiting::get);
        assertFalse(l.isAborted());
        // A pause that arrives after the hunt's last poll did not interrupt anything.
        waiting.set(true);
        assertFalse(l.yielded(), "only a pause the hunt actually saw sends the endpoint back to the queue");
    }

    @Test
    void aStopByTheUserIsNotMistakenForWaiting() {
        Recorder view = new Recorder();
        view.aborted = true;
        YieldingListener l = new YieldingListener(view, () -> false);
        assertTrue(l.isAborted(), "the user's Stop still reaches the hunt");
        assertFalse(l.yielded(), "a stopped hunt is skipped, not put back to be hunted again");
    }

    @Test
    void progressStillReachesTheRunView() {
        Recorder view = new Recorder();
        YieldingListener l = new YieldingListener(view, () -> false);
        l.onStageStart(null);
        l.onStageProgress(null, "step 1");
        l.onStageComplete(null, null);
        l.siteLog("line");
        assertEquals(7, l.onTestStarted2("probe", "", "", ""), "row ids come from the view, or results land on the wrong row");
        assertEquals(java.util.Arrays.asList("start", "progress:step 1", "complete", "log:line", "test:probe"), view.calls);
    }

    @Test
    void aHunterWithoutARunViewStillWorks() {
        YieldingListener l = new YieldingListener(null, () -> false);
        l.onStageStart(null);
        l.onStageProgress(null, "x");
        l.onStageComplete(null, null);
        l.onTestStarted("a", "b", "c", "d");
        l.onTestFinished("ok");
        l.onTestFinished2(1, "ok");
        l.onTestResult(1, new byte[0], new byte[0]);
        l.prepareSiteScan("t", 1);
        l.siteLog("x");
        l.siteStatus("x");
        l.siteDone(0, false);
        assertEquals(-1, l.onTestStarted2("a", "b", "c", "d"));
        assertFalse(l.isAborted());
    }

    /** A listener method added later and not forwarded here would silently vanish from the hunter's run view. */
    @Test
    void everyListenerMethodIsForwarded() {
        List<String> missing = new ArrayList<>();
        for (Method m : StageListener.class.getMethods()) {
            try {
                YieldingListener.class.getDeclaredMethod(m.getName(), m.getParameterTypes());
            } catch (NoSuchMethodException e) {
                missing.add(m.getName());
            }
        }
        assertTrue(missing.isEmpty(), "not forwarded: " + missing);
    }
}
