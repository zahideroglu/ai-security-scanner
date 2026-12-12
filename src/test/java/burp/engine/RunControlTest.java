package burp.engine;

import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;

import static org.junit.jupiter.api.Assertions.*;

class RunControlTest {

    /** A listener whose abort flag the test controls. */
    private static final class Stoppable extends LoggingStageListener {
        volatile boolean aborted;
        Stoppable() { super(new PrintWriter(new StringWriter())); }
        @Override public boolean isAborted() { return aborted; }
    }

    @Test
    void aRunStopsWhenItsListenerIsAborted() {
        Stoppable parent = new Stoppable();
        assertFalse(RunControl.stopped(parent));
        assertFalse(RunControl.stopped(null), "no listener, nothing to stop it");
        parent.aborted = true;
        assertTrue(RunControl.stopped(parent));
    }

    @Test
    void aSubRunFollowsTheRunItBelongsTo() {
        Stoppable parent = new Stoppable();
        StageListener child = new LoggingStageListener(new PrintWriter(new StringWriter()), parent);
        assertFalse(child.isAborted());
        parent.aborted = true;
        assertTrue(child.isAborted(), "stopping the campaign must stop the agent pass it started");
        assertFalse(new LoggingStageListener(new PrintWriter(new StringWriter())).isAborted());
    }
}
