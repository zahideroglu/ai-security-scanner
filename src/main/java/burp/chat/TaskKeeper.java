package burp.chat;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Keeps the tasks when Burp is closed: one encrypted file per task, in a folder per Burp project, so that one
 * customer's tasks do not turn up in another's project. A task holds real traffic, session values included, so
 * without a key nothing is written at all.
 *
 * <p>A file is replaced in one step and never edited; one that cannot be read is left as it is. Tasks nobody has
 * changed for {@link #KEEP_DAYS} days are deleted. A second Burp on the same project does not open the tasks the
 * first one has open, as each would overwrite the other's.
 *
 * <p>All file work happens on one thread of its own.
 */
public final class TaskKeeper {

    /** Encrypts what is written. Either throws when there is no key. */
    public interface Seal {
        byte[] seal(byte[] plain) throws Exception;
        byte[] open(byte[] sealed) throws Exception;
    }

    public static final int KEEP_DAYS = 90;
    private static final int VERSION = 1;
    private static final String SUFFIX = ".task";
    /** Decompressed size nobody's task reaches; a file claiming more is not one of ours. */
    private static final int MAX_PLAIN = 64 * 1024 * 1024;

    private final File root;
    private final Seal seal;
    private final Supplier<String> project;
    private final Consumer<String> log;
    private final long delayMs;
    private final ScheduledExecutorService io = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "chat-keeper");
        t.setDaemon(true);
        return t;
    });

    // Guarded by "this".
    private final Map<Conversation, String> ids = new IdentityHashMap<>(); // file name; "" once the user deleted it
    private final java.util.Set<Conversation> dirty = Collections.newSetFromMap(new IdentityHashMap<Conversation, Boolean>());
    private boolean scheduled, closed;
    private long lastSaveMs;

    // The io thread only.
    private File dir;
    private RandomAccessFile lockFile;
    private FileLock lock;
    private Problem said;

    public enum Problem {
        /** No encryption key: nothing is kept. */
        NO_KEY,
        /** The project's name is unknown: nothing is kept, as it could turn up in another customer's project. */
        NO_PROJECT,
        /** Another Burp has this project's tasks open. */
        IN_USE,
        /** Some files could not be read; they are still there. */
        UNREADABLE,
        /** Writing failed. */
        NOT_SAVED
    }

    private volatile Consumer<Problem> onProblem = p -> { };

    /** @param project the open project's name, null when unknown; asked once, off the EDT, and may take a while to answer */
    public TaskKeeper(File root, Seal seal, Supplier<String> project, Consumer<String> log) { this(root, seal, project, log, 2000); }

    TaskKeeper(File root, Seal seal, Supplier<String> project, Consumer<String> log, long delayMs) {
        this.root = root;
        this.seal = seal;
        this.project = project;
        this.log = log;
        this.delayMs = delayMs;
    }

    /**
     * Read the project's tasks in the background. {@code make} gives an empty conversation, {@code restored} gets
     * them all, oldest first, exactly once, and {@code problem} gets null when a problem has gone away.
     */
    public void start(Supplier<Conversation> make, Consumer<List<Conversation>> restored, Consumer<Problem> problem) {
        onProblem = problem;
        io.execute(() -> {
            List<Conversation> all = Collections.emptyList();
            try {
                all = open(make);
            } catch (Exception e) {
                log.accept("Saved tasks could not be opened: " + e);
                tell(Problem.NOT_SAVED);
            } finally {
                restored.accept(all);
            }
        });
    }

    /** Something in this task changed; it is saved shortly after. Any thread. */
    public synchronized void changed(Conversation c) {
        if (closed || "".equals(ids.get(c))) return;
        dirty.add(c);
        if (scheduled) return;
        scheduled = true;
        // A large task that changes all the time must not keep the disk busy.
        io.schedule(this::saveChanged, Math.max(delayMs, 10 * lastSaveMs), TimeUnit.MILLISECONDS);
    }

    /** The user deleted the task. */
    public synchronized void forget(Conversation c) {
        dirty.remove(c);
        final String id = ids.put(c, "");
        if (closed || id == null || id.isEmpty()) return;
        io.execute(() -> {
            try {
                if (dir != null) Files.deleteIfExists(new File(dir, id + SUFFIX).toPath());
            } catch (IOException e) {
                log.accept("A deleted task's file could not be removed: " + e);
            }
        });
    }

    /** Save what is left, all of {@code last} included, and let go of the files. Work under way is stopped first. */
    public void close(List<Conversation> last) {
        synchronized (this) {
            if (closed) return;
            for (Conversation c : last) if (!"".equals(ids.get(c))) dirty.add(c);
            closed = true;
        }
        for (Conversation c : last) c.suspend();
        java.util.concurrent.Future<?> end = io.submit(() -> {
            saveChanged();
            release();
        });
        try {
            end.get(15, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            log.accept("The last changes to the tasks may not have been saved: " + e);
        }
        io.shutdown();
    }

    // ================================================================== the io thread

    private List<Conversation> open(Supplier<Conversation> make) throws Exception {
        String name = project.get();
        dropOld();
        if (name == null) {
            log.accept("Tasks are not kept: the name of the Burp project could not be read from the window title.");
            tell(Problem.NO_PROJECT);
            return Collections.emptyList();
        }
        File d = new File(root, folder(name));
        privateDir(root);
        privateDir(d);
        dir = d;
        try {
            seal.seal(new byte[0]);
        } catch (Exception e) {
            log.accept("Tasks are not kept: " + e.getMessage());
            tell(Problem.NO_KEY);
            return Collections.emptyList();
        }
        if (!acquire()) {
            log.accept("Another Burp has this project's tasks open; they are not shown here.");
            tell(Problem.IN_USE);
            return Collections.emptyList();
        }
        File[] files = dir.listFiles((x, n) -> n.endsWith(SUFFIX));
        List<Conversation> out = new ArrayList<>();
        int bad = 0;
        for (File f : files == null ? new File[0] : files) {
            try {
                JSONObject o = new JSONObject(new String(unzip(seal.open(Files.readAllBytes(f.toPath()))), StandardCharsets.UTF_8));
                if (o.getInt("version") > VERSION) throw new IOException("written by a newer version");
                Conversation c = make.get();
                c.load(o.getJSONObject("task"), Blobs.read(o.optJSONObject("blobs")));
                synchronized (this) { ids.put(c, f.getName().substring(0, f.getName().length() - SUFFIX.length())); }
                out.add(c);
            } catch (Exception | OutOfMemoryError e) {
                bad++;
                log.accept("Saved task " + f.getName() + " could not be read and was left as it is: " + e);
            }
        }
        out.sort((a, b) -> Long.compare(a.updatedAt(), b.updatedAt()));
        if (bad > 0) tell(Problem.UNREADABLE);
        return out;
    }

    private void saveChanged() {
        List<Conversation> todo;
        synchronized (this) {
            scheduled = false;
            todo = new ArrayList<>(dirty);
            dirty.clear();
        }
        long t0 = System.nanoTime();
        boolean failed = false, wrote = false;
        for (Conversation c : todo) {
            if (dir == null || said == Problem.NO_KEY) break; // no project or no key
            if (!c.worthSaving()) continue;
            String id;
            synchronized (this) {
                id = ids.get(c);
                if ("".equals(id)) continue;
                if (id == null) ids.put(c, id = UUID.randomUUID().toString());
            }
            try {
                Blobs b = new Blobs();
                JSONObject task = c.save(b);
                byte[] plain = new JSONObject().put("version", VERSION).put("task", task).put("blobs", b.write())
                        .toString().getBytes(StandardCharsets.UTF_8);
                write(new File(dir, id + SUFFIX).toPath(), seal.seal(zip(plain)));
                wrote = true;
            } catch (Exception | OutOfMemoryError e) {
                failed = true;
                log.accept("A task could not be saved: " + e);
                synchronized (this) { if (!"".equals(ids.get(c))) dirty.add(c); } // with its next change
            }
        }
        if (failed) tell(Problem.NOT_SAVED);
        else if (wrote && said == Problem.NOT_SAVED) tell(null);
        synchronized (this) { lastSaveMs = (System.nanoTime() - t0) / 1_000_000L; }
    }

    private void tell(Problem p) {
        said = p;
        onProblem.accept(p);
    }

    /** A folder name that does not give away the project's. */
    static String folder(String project) {
        byte[] h = Blobs.sha256((project == null ? "" : project).getBytes(StandardCharsets.UTF_8));
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 8; i++) b.append(String.format("%02x", h[i]));
        return b.toString();
    }

    private void dropOld() {
        long before = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(KEEP_DAYS);
        File[] dirs = root.listFiles(File::isDirectory);
        for (File d : dirs == null ? new File[0] : dirs) {
            // ".tmp": left by a Burp that was killed while writing.
            File[] files = d.listFiles((x, n) -> n.endsWith(SUFFIX) || n.startsWith("new") && n.endsWith(".tmp"));
            for (File f : files == null ? new File[0] : files) {
                if (f.lastModified() > 0 && f.lastModified() < before && f.delete()) log.accept("Deleted a task unused for " + KEEP_DAYS + " days.");
            }
        }
    }

    private boolean acquire() throws IOException {
        lockFile = new RandomAccessFile(new File(dir, ".lock"), "rw");
        try {
            lock = lockFile.getChannel().tryLock();
        } catch (java.nio.channels.OverlappingFileLockException e) {
            lock = null; // this very Burp, through another copy of the extension
        }
        if (lock == null) { lockFile.close(); lockFile = null; }
        return lock != null;
    }

    private void release() {
        try {
            if (lock != null) lock.release();
            if (lockFile != null) lockFile.close();
        } catch (IOException ignore) {
            // the process is about to let go of it anyway
        }
    }

    private static boolean posix() { return FileSystems.getDefault().supportedFileAttributeViews().contains("posix"); }

    private static void privateDir(File d) throws IOException {
        Files.createDirectories(d.toPath());
        if (posix()) Files.setPosixFilePermissions(d.toPath(), PosixFilePermissions.fromString("rwx------"));
    }

    private static void write(Path to, byte[] data) throws IOException {
        Path tmp = posix()
                ? Files.createTempFile(to.getParent(), "new", ".tmp", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                : Files.createTempFile(to.getParent(), "new", ".tmp");
        try {
            Files.write(tmp, data);
            try {
                Files.move(tmp, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(tmp, to, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static byte[] zip(byte[] b) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(b.length / 3 + 100);
        try (GZIPOutputStream z = new GZIPOutputStream(out)) { z.write(b); }
        return out.toByteArray();
    }

    private static byte[] unzip(byte[] b) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(b.length * 3);
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(b))) {
            byte[] buf = new byte[64 * 1024];
            for (int n; (n = in.read(buf)) > 0; ) {
                if (out.size() + n > MAX_PLAIN) throw new IOException("too large");
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }
}
