package burp;

import burp.engine.AgentApprover;
import burp.engine.RunControl;
import burp.i18n.I18n;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.Supplier;

/**
 * The Burp UI side of {@link AgentApprover}: shows the request the agent wants to send and lets the tester
 * send it, send everything for the rest of the run, refuse it, or stop the run.
 *
 * <p>Prompts are shown one at a time, even when several agents run in parallel, so the tester never answers
 * a dialog that belongs to another run. A "send all" answer is remembered for that run only.
 */
public final class AgentApprovalDialog implements AgentApprover {

    private static final int MAX_SHOWN_CHARS = 8000;

    private final Supplier<Component> parent;
    private final Object promptLock = new Object();
    private final Map<Object, Boolean> approvedRuns = Collections.synchronizedMap(new WeakHashMap<Object, Boolean>());

    public AgentApprovalDialog(Supplier<Component> parent) {
        this.parent = parent;
    }

    @Override
    public Answer ask(Request r) {
        if (r == null || RunControl.isStoppingAll()) return Answer.DENY;
        if (r.runKey != null && Boolean.TRUE.equals(approvedRuns.get(r.runKey))) return Answer.ONCE;
        synchronized (promptLock) {
            // Another prompt of the same run may have been answered "send all" while this one waited.
            if (r.runKey != null && Boolean.TRUE.equals(approvedRuns.get(r.runKey))) return Answer.ONCE;
            final Answer[] out = { Answer.DENY };
            try {
                if (SwingUtilities.isEventDispatchThread()) {
                    out[0] = show(r);
                } else {
                    SwingUtilities.invokeAndWait(() -> out[0] = show(r));
                }
            } catch (Exception e) {
                out[0] = Answer.DENY;
            }
            if (out[0] == Answer.ALL_THIS_RUN && r.runKey != null) approvedRuns.put(r.runKey, Boolean.TRUE);
            return out[0];
        }
    }

    private Answer show(Request r) {
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        String kind = I18n.t(r.readOnly ? "agent.approve.kind.read" : "agent.approve.kind.write");
        String head = "<html><b>" + esc(r.method) + " " + esc(shorten(r.target, 140)) + "</b><br>"
                + esc(I18n.t("agent.approve.host")) + " " + esc(r.host) + "<br>"
                + esc(I18n.t("agent.approve.tool")) + " " + esc(r.tool) + " · " + esc(kind) + "<br>"
                + esc(I18n.t("agent.approve.why")) + " " + esc(shorten(r.description, 300)) + "</html>";
        panel.add(new JLabel(head), BorderLayout.NORTH);

        String raw = r.request == null ? "" : new String(r.request, StandardCharsets.ISO_8859_1);
        if (raw.length() > MAX_SHOWN_CHARS) raw = raw.substring(0, MAX_SHOWN_CHARS) + "\n…";
        JTextArea area = new JTextArea(raw, 16, 80);
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setCaretPosition(0);
        panel.add(new JScrollPane(area), BorderLayout.CENTER);

        Object[] options = {
                I18n.t("agent.approve.once"),
                I18n.t("agent.approve.all"),
                I18n.t("agent.approve.deny"),
                I18n.t("agent.approve.stop") };
        int choice = JOptionPane.showOptionDialog(parent == null ? null : parent.get(), panel,
                I18n.t("agent.approve.title"), JOptionPane.DEFAULT_OPTION,
                r.readOnly ? JOptionPane.QUESTION_MESSAGE : JOptionPane.WARNING_MESSAGE,
                null, options, options[2]);
        switch (choice) {
            case 0:  return Answer.ONCE;
            case 1:  return Answer.ALL_THIS_RUN;
            case 3:  return Answer.STOP;
            default: return Answer.DENY; // "deny" or the dialog was closed
        }
    }

    private static String shorten(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
