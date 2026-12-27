package burp.task;

import burp.Finding;
import burp.i18n.I18n;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * What the task screen shows, as plain state: the step rows, the line being worked on, the findings.
 * It listens to a {@link ScanTask} and can be asked at any moment what to draw — no Swing in here, so the
 * rules of the screen ("a skipped step is not a finished one", "a stopped task does not keep waiting") are
 * tested without a display.
 *
 * <p>Thread-safe: the task calls in from its worker thread, the screen reads from the EDT. After every change
 * the {@linkplain #setOnChange change hook} runs on the caller's thread; the screen uses it to schedule a
 * repaint. A hook that throws is ignored — the board never fails the task that feeds it.
 *
 * @author Zahid Eroglu
 */
public final class TaskBoard implements TaskListener {

    /** Lines kept for the detail log; older ones are dropped (the full log is in the scan log file). */
    public static final int MAX_LOG_LINES = 400;

    public enum Phase {
        /** No task yet (or the last one was dismissed): the start card is shown. */
        IDLE,
        RUNNING,
        /** The task is over — finished or stopped. */
        FINISHED
    }

    public enum RowState { PENDING, RUNNING, DONE, SKIPPED, FAILED, STOPPED, NOT_RUN }

    /** One step row, as it should be drawn. Immutable snapshot. */
    public static final class Row {
        public final TaskStep step;
        public final RowState state;
        /** How the step ended (already localized), "" until then. */
        public final String summary;
        /** Short position while running, e.g. "12 / 48"; "" when the step reported none. */
        public final String status;
        public final long durationMs;

        Row(TaskStep step, RowState state, String summary, String status, long durationMs) {
            this.step = step;
            this.state = state;
            this.summary = summary == null ? "" : summary;
            this.status = status == null ? "" : status;
            this.durationMs = durationMs;
        }
    }

    private final LongSupplier clock;
    private volatile Runnable onChange;

    private Phase phase = Phase.IDLE;
    private String target = "";
    private boolean testEnv = false;
    private boolean stopped = false;
    private long startedAt = 0;
    private long endedAt = 0;
    private final List<Row> rows = new ArrayList<>();
    private TaskStep current = null;
    private String nowLine = "";
    private final ArrayDeque<String> log = new ArrayDeque<>();
    private long linesSeen = 0;
    /** Shape of the newest progress line, or null when the newest log line is not a progress line. */
    private String lastShape = null;
    private final List<Finding> confirmed = new ArrayList<>();
    private final List<Finding> review = new ArrayList<>();
    private final Set<Finding> seen = Collections.newSetFromMap(new IdentityHashMap<Finding, Boolean>());

    public TaskBoard() { this(System::currentTimeMillis); }

    /** @param clock milliseconds source (tests pass their own) */
    public TaskBoard(LongSupplier clock) { this.clock = clock; }

    /** Called (on the changing thread) after every change. */
    public void setOnChange(Runnable onChange) { this.onChange = onChange; }

    // ------------------------------------------------------------------ driven by the screen

    /** A task for {@code target} is about to start: show it at once, before the worker reports. */
    public void begin(String target, boolean testEnv) {
        synchronized (this) {
            clear();
            this.phase = Phase.RUNNING;
            this.target = target == null ? "" : target;
            this.testEnv = testEnv;
            this.startedAt = clock.getAsLong();
        }
        changed();
    }

    /** Back to the start card. */
    public void reset() {
        synchronized (this) {
            clear();
            this.phase = Phase.IDLE;
        }
        changed();
    }

    private void clear() {
        rows.clear();
        current = null;
        nowLine = "";
        log.clear();
        lastShape = null;
        linesSeen = 0;
        confirmed.clear();
        review.clear();
        seen.clear();
        stopped = false;
        target = "";
        testEnv = false;
        startedAt = 0;
        endedAt = 0;
    }

    // ------------------------------------------------------------------ driven by the task

    @Override
    public void onTaskStarted(List<TaskStep> plan) {
        synchronized (this) {
            if (phase != Phase.RUNNING) return;
            rows.clear();
            if (plan != null) for (TaskStep s : plan) rows.add(new Row(s, RowState.PENDING, "", "", 0));
        }
        changed();
    }

    @Override
    public void onStepStarted(TaskStep step) {
        synchronized (this) {
            int i = indexOf(step);
            if (phase != Phase.RUNNING || i < 0) return;
            Row r = rows.get(i);
            rows.set(i, new Row(step, RowState.RUNNING, "", r.status, 0));
            current = step;
            nowLine = "";
        }
        changed();
    }

    @Override
    public void onStepProgress(TaskStep step, String message) {
        if (message == null) return;
        String line = message.trim();
        if (line.isEmpty()) return;
        synchronized (this) {
            if (phase != Phase.RUNNING) return;
            nowLine = line;
            appendProgress(line);
        }
        changed();
    }

    private void append(String line) {
        log.addLast(line);
        linesSeen++;
        while (log.size() > MAX_LOG_LINES) log.removeFirst();
    }

    /**
     * A progress line. A counter that ticks ("Matris: 12/19 …") or the same line said again replaces the
     * previous tick instead of stacking up, so the log reads as what happened, not as nineteen copies of
     * one sentence. Nothing is lost: every line still goes to the scan log file.
     */
    private void appendProgress(String line) {
        String shape = shapeOf(line);
        if (shape.equals(lastShape) && !log.isEmpty()) log.removeLast();
        append(line);
        lastShape = shape;
    }

    /** "k/n" counters standing on their own (not part of a path or a word) → "#/#"; everything else as is. */
    static String shapeOf(String line) {
        return COUNTER.matcher(line).replaceAll("#/#");
    }

    /** Lengths are bounded (no counter has ten digits), so a long run of digits cannot slow the match down. */
    private static final java.util.regex.Pattern COUNTER =
            java.util.regex.Pattern.compile("(?<![\\w/.])\\d{1,9}\\s{0,4}/\\s{0,4}\\d{1,9}(?![\\w/.])");

    @Override
    public void onStepStatus(TaskStep step, String status) {
        synchronized (this) {
            int i = indexOf(step);
            if (phase != Phase.RUNNING || i < 0) return;
            Row r = rows.get(i);
            rows.set(i, new Row(step, r.state, r.summary, status == null ? "" : status.trim(), r.durationMs));
        }
        changed();
    }

    @Override
    public void onStepFinished(TaskStep step, StepOutcome outcome) {
        if (outcome == null) return;
        synchronized (this) {
            int i = indexOf(step);
            if (phase != Phase.RUNNING || i < 0) return;
            rows.set(i, new Row(step, stateFor(outcome.status), outcome.summary, "", outcome.durationMs));
            if (current == step) current = null;
            // How the step ended is part of the story the log tells (a failure must not scroll by unseen).
            lastShape = null;
            if (!outcome.summary.isEmpty()) append("[" + I18n.t(step.labelKey()) + "] " + outcome.summary);
            for (Finding f : outcome.findings) {
                if (f == null || f.isFalsePositive() || !seen.add(f)) continue;
                if (f.isForReview()) review.add(f); else confirmed.add(f);
            }
        }
        changed();
    }

    @Override
    public void onTaskFinished(TaskSummary summary) {
        synchronized (this) {
            if (phase != Phase.RUNNING) return;
            phase = Phase.FINISHED;
            stopped = summary != null && summary.stopped;
            endedAt = clock.getAsLong();
            current = null;
            // Nothing is left "waiting" or "running" once the task is over.
            for (int i = 0; i < rows.size(); i++) {
                Row r = rows.get(i);
                if (r.state == RowState.PENDING) {
                    rows.set(i, new Row(r.step, RowState.NOT_RUN, r.summary, "", r.durationMs));
                } else if (r.state == RowState.RUNNING) {
                    rows.set(i, new Row(r.step, RowState.STOPPED, r.summary, "", r.durationMs));
                }
            }
        }
        changed();
    }

    private static RowState stateFor(StepOutcome.Status s) {
        switch (s) {
            case DONE:    return RowState.DONE;
            case SKIPPED: return RowState.SKIPPED;
            case FAILED:  return RowState.FAILED;
            case STOPPED: return RowState.STOPPED;
            default:      return RowState.NOT_RUN;
        }
    }

    private int indexOf(TaskStep step) {
        for (int i = 0; i < rows.size(); i++) if (rows.get(i).step == step) return i;
        return -1;
    }

    private void changed() {
        Runnable r = onChange;
        if (r == null) return;
        try {
            r.run();
        } catch (RuntimeException ignored) {
            // The screen's problem, not the task's.
        }
    }

    // ------------------------------------------------------------------ read by the screen

    public synchronized Phase phase() { return phase; }

    public synchronized String target() { return target; }

    /** True when the task was started with the test-environment consent (writes allowed). */
    public synchronized boolean testEnv() { return testEnv; }

    public synchronized boolean wasStopped() { return stopped; }

    public synchronized List<Row> rows() { return Collections.unmodifiableList(new ArrayList<>(rows)); }

    public synchronized int planSize() { return rows.size(); }

    /** The step that is running now, or null. */
    public synchronized TaskStep currentStep() { return current; }

    /**
     * Where the task is, 1-based: the running step's place in the plan, or — between steps and at the end —
     * how many steps are behind us. 0 before the first step.
     */
    public synchronized int stepPosition() {
        int behind = 0;
        for (int i = 0; i < rows.size(); i++) {
            RowState s = rows.get(i).state;
            if (s == RowState.RUNNING) return i + 1;
            if (s != RowState.PENDING && s != RowState.NOT_RUN) behind = i + 1;
        }
        return behind;
    }

    public synchronized int failedCount() {
        int n = 0;
        for (Row r : rows) if (r.state == RowState.FAILED) n++;
        return n;
    }

    /** The latest line from the running step ("" when it has said nothing yet). */
    public synchronized String nowLine() { return nowLine; }

    /** The newest {@code max} log lines, oldest first. */
    public synchronized List<String> recentLines(int max) {
        List<String> out = new ArrayList<>();
        if (max <= 0) return out;
        int skip = Math.max(0, log.size() - max);
        Iterator<String> it = log.iterator();
        while (it.hasNext()) {
            String s = it.next();
            if (skip > 0) { skip--; continue; }
            out.add(s);
        }
        return out;
    }

    public synchronized int logSize() { return log.size(); }

    /** How many lines were ever logged in this task — changes exactly when the log does. */
    public synchronized long linesSeen() { return linesSeen; }

    /**
     * Findings that stand as verified, in the order they arrived. A finding marked as a false positive since
     * it arrived (here or in the Findings tab — it is the same object) is no longer one of them.
     */
    public synchronized List<Finding> confirmed() { return standing(confirmed); }

    /** Leads for a human to check (false positives left out, as above). */
    public synchronized List<Finding> review() { return standing(review); }

    private static List<Finding> standing(List<Finding> list) {
        List<Finding> out = new ArrayList<>(list.size());
        for (Finding f : list) if (!f.isFalsePositive()) out.add(f);
        return Collections.unmodifiableList(out);
    }

    /**
     * Take {@code finding} off the shelf for good (the user judged it a false positive). It does not come
     * back if a later step reports the same object again. Returns false when it was not on the shelf.
     */
    public boolean dismiss(Finding finding) {
        if (finding == null) return false;
        boolean removed;
        synchronized (this) {
            removed = removeSame(confirmed, finding) | removeSame(review, finding);
            seen.add(finding);
        }
        if (removed) changed();
        return removed;
    }

    /** Remove by identity: two findings with equal text are still two findings. */
    private static boolean removeSame(List<Finding> list, Finding f) {
        for (Iterator<Finding> it = list.iterator(); it.hasNext(); ) {
            if (it.next() == f) {
                it.remove();
                return true;
            }
        }
        return false;
    }

    /** Milliseconds since the task began; stands still once it is over. 0 when idle. */
    public synchronized long elapsedMs() {
        if (phase == Phase.IDLE || startedAt == 0) return 0;
        long end = phase == Phase.FINISHED ? endedAt : clock.getAsLong();
        return Math.max(0, end - startedAt);
    }
}
