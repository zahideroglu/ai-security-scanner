package burp.scan;

import burp.IBurpExtenderCallbacks;
import burp.Settings;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.function.Supplier;

/**
 * A thin wrapper around Burp's callbacks object that every component of this extension receives. It
 * forwards every call unchanged, except that the request bytes of our own {@code makeHttpRequest} calls
 * are passed through {@link ScanMarker#tagBytes} first (when the marker is enabled).
 *
 * <p>Because only this extension holds the wrapper, only this extension's requests are tagged — never
 * another extension's, never the user's own Proxy/Repeater traffic. It is also the single place all of
 * our target traffic passes through.
 *
 * @author Zahid Eroglu
 */
public final class TaggingCallbacks implements InvocationHandler {

    private final IBurpExtenderCallbacks real;
    private final Supplier<Settings> settings;

    private TaggingCallbacks(IBurpExtenderCallbacks real, Supplier<Settings> settings) {
        this.real = real;
        this.settings = settings;
    }

    /**
     * Wrap {@code real}. Never fails: if the wrapper cannot be created the real object is returned and the
     * only consequence is that requests go out untagged.
     */
    public static IBurpExtenderCallbacks wrap(IBurpExtenderCallbacks real, Supplier<Settings> settings) {
        if (real == null) return null;
        try {
            return (IBurpExtenderCallbacks) Proxy.newProxyInstance(
                    IBurpExtenderCallbacks.class.getClassLoader(),
                    new Class<?>[]{IBurpExtenderCallbacks.class},
                    new TaggingCallbacks(real, settings));
        } catch (Throwable t) {
            return real;
        }
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        if (args != null && "makeHttpRequest".equals(method.getName())) {
            try {
                Settings s = settings == null ? null : settings.get();
                if (s != null && s.isScanMarkerEnabled()) {
                    for (int i = 0; i < args.length; i++) {
                        if (args[i] instanceof byte[]) {           // the request is the only byte[] argument
                            args[i] = ScanMarker.tagBytes((byte[]) args[i], s.getScanMarkerHeader());
                            break;
                        }
                    }
                }
            } catch (Exception ignore) {
                // tagging is best-effort and must never stop a request
            }
        }
        try {
            return method.invoke(real, args);
        } catch (InvocationTargetException e) {
            throw e.getCause() != null ? e.getCause() : e;
        }
    }
}
