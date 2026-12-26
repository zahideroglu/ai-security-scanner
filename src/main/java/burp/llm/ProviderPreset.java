package burp.llm;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Catalog of well-known LLM providers the extension can talk to.
 *
 * <p>Each preset fixes three things the HTTP layer needs to know:
 * <ul>
 *   <li>{@link WireFormat} — which request/response shape the endpoint speaks
 *       (OpenAI Chat Completions or Anthropic Messages);</li>
 *   <li>{@link AuthStyle} — which header carries the API key;</li>
 *   <li>a default base URL plus a few example model ids for the editable model box.</li>
 * </ul>
 *
 * <p>The base URL and model stay user-editable; a preset only pre-fills them. "Custom"
 * keeps whatever the user typed and talks OpenAI-compatible with a Bearer key, which
 * covers most self-hosted gateways and proxies.
 */
public final class ProviderPreset {

    /** Request/response shape spoken by the endpoint. */
    public enum WireFormat { OPENAI, ANTHROPIC }

    /** How the API key is sent. */
    public enum AuthStyle {
        /** {@code Authorization: Bearer <key>} — OpenAI and almost every compatible server. */
        BEARER,
        /** {@code api-key: <key>} — Azure OpenAI. */
        AZURE_API_KEY,
        /** {@code x-api-key: <key>} plus {@code anthropic-version} — Anthropic. */
        X_API_KEY
    }

    public final String id;
    public final String label;
    public final WireFormat wireFormat;
    public final AuthStyle authStyle;
    public final String defaultBaseUrl;
    public final boolean keyRequired;
    public final boolean local;
    private final List<String> exampleModels;

    private ProviderPreset(String id, String label, WireFormat wireFormat, AuthStyle authStyle,
                           String defaultBaseUrl, boolean keyRequired, boolean local, String... exampleModels) {
        this.id = id;
        this.label = label;
        this.wireFormat = wireFormat;
        this.authStyle = authStyle;
        this.defaultBaseUrl = defaultBaseUrl;
        this.keyRequired = keyRequired;
        this.local = local;
        List<String> models = new ArrayList<>();
        Collections.addAll(models, exampleModels);
        this.exampleModels = Collections.unmodifiableList(models);
    }

    public List<String> exampleModels() {
        return exampleModels;
    }

    @Override
    public String toString() {
        return label;   // shown directly in Swing combo boxes
    }

    // ---- Catalog --------------------------------------------------------------------------

    public static final String CUSTOM = "custom";
    public static final String LOCAL_CUSTOM = "local-custom";

    private static final Map<String, ProviderPreset> HOSTED = new LinkedHashMap<>();
    private static final Map<String, ProviderPreset> LOCAL = new LinkedHashMap<>();

    private static void hosted(ProviderPreset p) { HOSTED.put(p.id, p); }
    private static void local(ProviderPreset p) { LOCAL.put(p.id, p); }

    static {
        // Hosted / cloud providers (API key required unless noted).
        hosted(new ProviderPreset("openai", "OpenAI", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://api.openai.com/v1", true, false,
                "gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-4.1"));
        hosted(new ProviderPreset("anthropic", "Anthropic (Claude)", WireFormat.ANTHROPIC, AuthStyle.X_API_KEY,
                "https://api.anthropic.com/v1", true, false,
                "claude-sonnet-5-5", "claude-haiku-5-5"));
        hosted(new ProviderPreset("gemini", "Google Gemini", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://generativelanguage.googleapis.com/v1beta/openai", true, false,
                "gemini-2.5-flash", "gemini-2.5-pro"));
        hosted(new ProviderPreset("azure", "Azure OpenAI", WireFormat.OPENAI, AuthStyle.AZURE_API_KEY,
                "https://YOUR-RESOURCE.openai.azure.com/openai/v1", true, false,
                "your-deployment-name"));
        hosted(new ProviderPreset("openrouter", "OpenRouter", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://openrouter.ai/api/v1", true, false,
                "openai/gpt-4o-mini", "anthropic/claude-sonnet-5-5", "google/gemini-2.5-flash",
                "deepseek/deepseek-chat", "qwen/qwen-2.5-72b-instruct", "meta-llama/llama-3.3-70b-instruct"));
        hosted(new ProviderPreset("mistral", "Mistral", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://api.mistral.ai/v1", true, false,
                "mistral-large-latest", "mistral-small-latest"));
        hosted(new ProviderPreset("deepseek", "DeepSeek", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://api.deepseek.com/v1", true, false,
                "deepseek-chat", "deepseek-reasoner"));
        hosted(new ProviderPreset("groq", "Groq", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://api.groq.com/openai/v1", true, false,
                "llama-3.3-70b-versatile"));
        hosted(new ProviderPreset("together", "Together AI", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://api.together.xyz/v1", true, false,
                "meta-llama/Llama-3.3-70B-Instruct-Turbo"));
        hosted(new ProviderPreset("xai", "xAI (Grok)", WireFormat.OPENAI, AuthStyle.BEARER,
                "https://api.x.ai/v1", true, false,
                "grok-3-mini"));
        hosted(new ProviderPreset("litellm", "LiteLLM proxy", WireFormat.OPENAI, AuthStyle.BEARER,
                "http://localhost:4000/v1", false, false,
                "gpt-4o-mini"));
        hosted(new ProviderPreset("vllm-remote", "vLLM server", WireFormat.OPENAI, AuthStyle.BEARER,
                "http://localhost:8000/v1", false, false,
                "Qwen/Qwen2.5-Coder-32B-Instruct"));
        hosted(new ProviderPreset(CUSTOM, "Custom (OpenAI-compatible)", WireFormat.OPENAI, AuthStyle.BEARER,
                "", false, false,
                "gpt-4o-mini"));

        // Local servers (no key; plain http to localhost allowed).
        local(new ProviderPreset("ollama", "Ollama", WireFormat.OPENAI, AuthStyle.BEARER,
                "http://localhost:11434/v1", false, true,
                "qwen2.5-coder:7b", "llama3.1:8b", "mistral:7b"));
        local(new ProviderPreset("lmstudio", "LM Studio", WireFormat.OPENAI, AuthStyle.BEARER,
                "http://localhost:1234/v1", false, true));
        local(new ProviderPreset("llamacpp", "llama.cpp", WireFormat.OPENAI, AuthStyle.BEARER,
                "http://localhost:8080/v1", false, true));
        local(new ProviderPreset("vllm", "vLLM", WireFormat.OPENAI, AuthStyle.BEARER,
                "http://localhost:8000/v1", false, true));
        local(new ProviderPreset("litellm-local", "LiteLLM", WireFormat.OPENAI, AuthStyle.BEARER,
                "http://localhost:4000/v1", false, true));
        local(new ProviderPreset(LOCAL_CUSTOM, "Custom", WireFormat.OPENAI, AuthStyle.BEARER,
                "", false, true));
    }

    private ProviderPreset() { throw new AssertionError(); }

    public static List<ProviderPreset> hostedPresets() {
        return new ArrayList<>(HOSTED.values());
    }

    public static List<ProviderPreset> localPresets() {
        return new ArrayList<>(LOCAL.values());
    }

    /** Hosted preset by id; unknown or blank ids fall back to {@link #CUSTOM}. */
    public static ProviderPreset hosted(String id) {
        ProviderPreset p = id == null ? null : HOSTED.get(id.trim().toLowerCase(java.util.Locale.ROOT));
        return p != null ? p : HOSTED.get(CUSTOM);
    }

    /** Local preset by id; unknown or blank ids fall back to {@link #LOCAL_CUSTOM}. */
    public static ProviderPreset local(String id) {
        ProviderPreset p = id == null ? null : LOCAL.get(id.trim().toLowerCase(java.util.Locale.ROOT));
        return p != null ? p : LOCAL.get(LOCAL_CUSTOM);
    }

    /**
     * Best guess at the hosted preset for a base URL that was saved before presets were
     * persisted. Matches on host so existing users land on the right wire format.
     */
    public static String guessHostedId(String baseUrl) {
        if (baseUrl == null) return CUSTOM;
        String u = baseUrl.toLowerCase(java.util.Locale.ROOT);
        if (u.contains("api.anthropic.com")) return "anthropic";
        if (u.contains("generativelanguage.googleapis.com")) return "gemini";
        if (u.contains(".openai.azure.com")) return "azure";
        if (u.contains("api.openai.com")) return "openai";
        if (u.contains("openrouter.ai")) return "openrouter";
        if (u.contains("api.mistral.ai")) return "mistral";
        if (u.contains("api.deepseek.com")) return "deepseek";
        if (u.contains("api.groq.com")) return "groq";
        if (u.contains("api.together.xyz")) return "together";
        if (u.contains("api.x.ai")) return "xai";
        return CUSTOM;
    }
}
