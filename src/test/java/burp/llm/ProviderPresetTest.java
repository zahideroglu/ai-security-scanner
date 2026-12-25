package burp.llm;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ProviderPresetTest {

    @Test
    void coversTheMainProviders() {
        Set<String> ids = new HashSet<>();
        for (ProviderPreset p : ProviderPreset.hostedPresets()) ids.add(p.id);
        for (String id : new String[]{"openai", "anthropic", "gemini", "azure", "openrouter", "mistral",
                "deepseek", "groq", "together", "xai", "litellm", "vllm-remote", "custom"}) {
            assertTrue(ids.contains(id), id);
        }
        Set<String> local = new HashSet<>();
        for (ProviderPreset p : ProviderPreset.localPresets()) local.add(p.id);
        for (String id : new String[]{"ollama", "lmstudio", "llamacpp", "vllm", "litellm-local", "local-custom"}) {
            assertTrue(local.contains(id), id);
        }
    }

    @Test
    void anthropicUsesNativeFormatAndXApiKey() {
        ProviderPreset p = ProviderPreset.hosted("anthropic");
        assertEquals(ProviderPreset.WireFormat.ANTHROPIC, p.wireFormat);
        assertEquals(ProviderPreset.AuthStyle.X_API_KEY, p.authStyle);
    }

    @Test
    void azureUsesApiKeyHeader() {
        assertEquals(ProviderPreset.AuthStyle.AZURE_API_KEY, ProviderPreset.hosted("azure").authStyle);
    }

    @Test
    void unknownIdFallsBackToCustom() {
        assertEquals(ProviderPreset.CUSTOM, ProviderPreset.hosted("nope").id);
        assertEquals(ProviderPreset.CUSTOM, ProviderPreset.hosted(null).id);
        assertEquals(ProviderPreset.LOCAL_CUSTOM, ProviderPreset.local("nope").id);
    }

    @Test
    void guessesPresetFromSavedUrl() {
        assertEquals("anthropic", ProviderPreset.guessHostedId("https://api.anthropic.com/v1"));
        assertEquals("openrouter", ProviderPreset.guessHostedId("https://openrouter.ai/api/v1"));
        assertEquals("gemini", ProviderPreset.guessHostedId("https://generativelanguage.googleapis.com/v1beta/openai"));
        assertEquals("openai", ProviderPreset.guessHostedId("https://api.openai.com/v1"));
        assertEquals("custom", ProviderPreset.guessHostedId("https://llm.internal.example/v1"));
    }

    @Test
    void cloudPresetsUseHttps() {
        for (ProviderPreset p : ProviderPreset.hostedPresets()) {
            if (p.keyRequired) assertTrue(p.defaultBaseUrl.startsWith("https://"), p.id);
        }
    }

    /** Under a Turkish default locale "I".toLowerCase() is a dotless "ı": ids and hosts must not be folded with it. */
    @Test
    void presetLookupDoesNotDependOnTheDefaultLocale() {
        java.util.Locale before = java.util.Locale.getDefault();
        java.util.Locale.setDefault(new java.util.Locale("tr", "TR"));
        try {
            assertEquals("openai", ProviderPreset.hosted("OPENAI").id);
            assertTrue(ProviderPreset.hosted("OpenAI").keyRequired, "an unknown id would fall back to the keyless custom preset");
            assertEquals("gemini", ProviderPreset.hosted("GEMINI").id);
            assertEquals("openai", ProviderPreset.guessHostedId("https://API.OPENAI.COM/v1"));
            assertEquals(ProviderPreset.local("ollama").id, ProviderPreset.local("OLLAMA").id);
        } finally {
            java.util.Locale.setDefault(before);
        }
    }
}
