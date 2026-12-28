package burp.i18n;

import java.util.HashMap;
import java.util.Map;

/**
 * Tiny self-contained i18n catalog (Turkish / English). Every user-facing string lives here
 * keyed by a stable id; {@link #t(String)} returns it in the current language.
 *
 * <p>Design notes:
 * <ul>
 *   <li>The catalog is held in code (not a {@code .properties} resource) so it always
 *       loads from the Burp fat-jar regardless of classloader quirks.</li>
 *   <li>Missing/empty translations fall back to Turkish, then to the key itself — so a
 *       half-migrated UI never shows blanks.</li>
 *   <li>Switching is live: see {@link I18nUI#relocalize(java.awt.Component)}.</li>
 * </ul>
 *
 * @author Zahid Eroglu
 */
public final class I18n {

    public enum Lang { TR, EN }

    private static volatile Lang current = Lang.TR;
    private static final Map<String, String[]> C = new HashMap<>(); // key -> {tr, en}

    private I18n() {}

    // ---- language state -----------------------------------------------------

    public static void setLang(Lang l) { if (l != null) current = l; }

    /** Accepts "tr"/"en" (case-insensitive); anything else → Turkish. */
    public static void setLang(String code) {
        current = (code != null && code.trim().toLowerCase(java.util.Locale.ROOT).startsWith("en")) ? Lang.EN : Lang.TR;
    }

    public static Lang getLang() { return current; }

    /** Two-letter code for persistence ("tr"/"en"). */
    public static String code() { return current == Lang.EN ? "en" : "tr"; }

    public static boolean isTr() { return current == Lang.TR; }

    // ---- lookup -------------------------------------------------------------

    /** Translate by key in the current language (TR fallback, then the key). */
    public static String t(String key) {
        if (key == null) return "";
        String[] v = C.get(key);
        if (v == null) return key;
        String s = (current == Lang.EN) ? v[1] : v[0];
        if (s == null || s.isEmpty()) s = v[0];
        // Strip decorative emoji when the running font can't render them (avoids □ tofu on
        // every label/button/tooltip). No-op on emoji-capable fonts. See Glyphs.
        return Glyphs.clean((s == null) ? key : s);
    }

    /** Translate with positional {0},{1}... placeholders. */
    public static String t(String key, Object... args) {
        String s = t(key);
        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                s = s.replace("{" + i + "}", String.valueOf(args[i]));
            }
        }
        return s;
    }

    private static void put(String key, String tr, String en) { C.put(key, new String[]{tr, en}); }

    // =====================================================================
    //  Catalog. Grouped by UI area. Extend phase by phase.
    // =====================================================================
    static {
        // ---- tab captions ----
        put("tab.scanner",    "Tarayıcı",       "Scanner");
        put("tab.findings",   "Bulgular",       "Findings");
        put("tab.authmatrix", "Yetki Matrisi",  "Authorization Matrix");
        put("tab.copilot",    "Copilot",        "Copilot");
        put("tab.settings",   "Ayarlar",        "Settings");

        // ---- right-click context menu (BurpExtender.createMenuItems) ----
        put("menu.everything", "Hepsini Tara — Tam Otomatik (arka planda)",
                               "Scan Everything — Fully Automatic (background)");
        put("menu.everything.tip",
                "Tek tıkla tüm kampanyaları arka planda çalıştırır: bu isteğin tam taraması, site + proxy "
                        + "history ve otomatik yetki matrisi (BOLA/IDOR/yetki yükseltme)",
                "Runs every campaign in the background with one click: full scan of this request, site + proxy "
                        + "history and the automatic authorization matrix (BOLA/IDOR/priv-esc)");
        put("menu.everything.tip.ai", " + AI yüzey keşfi ve ground-truth/agentic BOLA senaryoları",
                                       " + AI surface discovery and ground-truth/agentic BOLA scenarios");
        put("menu.everything.tip.noai", " (AI kapalı — AI adımları atlanır)", " (AI off — AI steps are skipped)");
        put("menu.thisreq", "Tara — Sadece bu istek (hızlı)", "Scan — This request only (fast)");
        put("menu.thisreq.tip",
                "Yalnızca seçili isteği tüm modüllerle hızlıca tarar (site/history ve yetki senaryoları olmadan)",
                "Quickly scans only the selected request with all modules (no site/history or authz scenarios)");
        put("menu.thisreq.tip.ai", " + AI Pentester", " + AI Pentester");
        put("menu.addsession", "Add Session (rol ekle — opsiyonel)", "Add Session (add role — optional)");
        put("menu.addsession.tip",
                "Bu isteğin auth token'larını bir rol olarak kaydet. Opsiyonel — yetki matrisi rolleri "
                        + "history'den otomatik de bulur; elle rol eklemek doğruluğu artırır.",
                "Register this request's auth tokens as a role. Optional — the authorization matrix also "
                        + "auto-discovers roles from history; adding one manually improves accuracy.");
        put("menu.loginprofile", "🔐 Login isteği olarak kaydet (oto re-login)",
                                 "🔐 Save as login request (auto re-login)");
        put("menu.ai.explain", "🤖 Seçimi açıkla (AI)", "🤖 Explain selection (AI)");
        put("menu.ai.explain.tip",
                "Seçtiğin metnin ne olduğunu ve güvenlik açısından önemini açıklar. Hedefe istek göndermez.",
                "Explains what the selected text is and whether it matters for security. Sends nothing to the target.");
        put("menu.ai.explain.title", "Seçimi açıkla: {0}", "Explain selection: {0}");
        put("menu.ai.explore", "🤖 Bu isteği keşfet (AI)", "🤖 Explore this request (AI)");
        put("menu.ai.explore.tip",
                "Uç noktanın ne yaptığını, saldırı yüzeyini ve Repeater'da denenecek test fikirlerini çıkarır. "
                        + "Hedefe istek göndermez.",
                "Describes the endpoint, its attack surface and test ideas to try in Repeater. "
                        + "Sends nothing to the target.");
        put("menu.ai.explore.title", "İsteği keşfet: {0}", "Explore request: {0}");
        put("menu.ai.exploreIssue", "🤖 Bu bulguyu incele (AI)", "🤖 Explore this issue (AI)");
        put("menu.ai.exploreIssue.tip",
                "Scanner bulgusunun gerçek olup olmadığını, nasıl doğrulanacağını ve düzeltmesini açıklar. "
                        + "Hedefe istek göndermez.",
                "Assesses whether the scanner issue is real, how to confirm it and how to fix it. "
                        + "Sends nothing to the target.");
        put("menu.ai.exploreIssue.title", "Bulguyu incele: {0}", "Explore issue: {0}");
        put("menu.ai.notConfigured",
                "Bu özellik için bir yapay zekâ sağlayıcısı gerekli. Ayarlar → API'den yerel model, API anahtarı "
                        + "veya gateway seç.",
                "This needs an AI provider. Pick a local model, an API key or a gateway in Settings → API.");
        put("copilot.task.queued", "Copilot şu an yanıt veriyor; bu görev sıraya alındı, bitince başlayacak.",
                "The Copilot is still answering; this task is queued and starts when it is done.");
        put("copilot.task.followup", "Aynı konuda takip sorusu sorabilirsin.",
                "You can ask a follow-up question about the same item.");
        put("menu.loginprofile.tip",
                "Bu login isteğini ŞİFRELİ saklar; tarama sırasında oturum düşerse araç bu isteği tekrarlayıp "
                        + "kendini yeniden login eder. Şifreleme anahtarı OS keychain'de tutulur.",
                "Stores this login request ENCRYPTED; if the session drops during a scan the tool replays it to "
                        + "re-login itself. The encryption key is kept in the OS keychain.");

        // ---- Scanner tab: launcher toolbar + run list (DetectionPanel) ----
        put("scan.launch.everything", "🚀 Hepsini Tara", "🚀 Scan Everything");
        put("scan.launch.everything.tip",
                "Bir istek seç → tüm kampanyaları arka planda çalıştır (tam tarama, site+history, "
                        + "otomatik yetki matrisi; AI açıksa yüzey keşfi + BOLA senaryoları)",
                "Pick a request → run every campaign in the background (full scan, site+history, "
                        + "automatic authorization matrix; if AI is on: surface discovery + BOLA scenarios)");
        put("scan.launch.thisreq", "⚡ Tara — Sadece bu istek", "⚡ Scan — This request only");
        put("scan.launch.thisreq.tip",
                "Bir istek seç → yalnızca o isteği hızlıca tara (deterministik + AI). Aktif taramalar listesine eklenir.",
                "Pick a request → quickly scan only that request (deterministic + AI). Added to the active-scan list.");
        put("scan.launch.domain", "🌐 Scan Domain", "🌐 Scan Domain");
        put("scan.launch.domain.tip",
                "Bir istek seç → o host'un tüm site + proxy history girdili uçlarını deterministik tara",
                "Pick a request → deterministically scan all input-bearing site + proxy-history endpoints of that host");

        put("scan.header.title", "🛡️ Aktif Taramalar", "🛡️ Active Scans");
        put("scan.count", "· {0} çalıştırma", "· {0} runs");
        put("scan.btn.closeFinished", "Bitenleri Kapat", "Close Finished");
        put("scan.btn.closeFinished.tip", "Tamamlanan çalıştırmaların sekmelerini kapat",
                                          "Close the tabs of finished runs");
        put("scan.btn.closeAll", "Tümünü Kapat", "Close All");
        put("scan.btn.closeAll.tip", "Tüm çalıştırma sekmelerini kapat (çalışanlar durdurulur)",
                                     "Close all run tabs (running ones are aborted)");
        put("scan.tab.info", "Bilgi", "Info");
        put("scan.placeholder",
                "\nHenüz çalıştırma yok.\n\n"
                        + "Yukarıdaki 🚀 Hepsini Tara / ⚡ Tara — Sadece bu istek / 🌐 Scan Domain\n"
                        + "butonlarını kullanın ya da bir isteğe sağ tıklayın → AppSecHunter ▸ Hepsini Tara.",
                "\nNo runs yet.\n\n"
                        + "Use the 🚀 Scan Everything / ⚡ Scan — This request only / 🌐 Scan Domain\n"
                        + "buttons above, or right-click a request → AppSecHunter ▸ Scan Everything.");
        put("scan.run.close", "Kapat", "Close");
        put("scan.run.closeOthers", "Diğerlerini Kapat", "Close Others");
        put("scan.run.closeAll", "Tümünü Kapat", "Close All");
        put("scan.run.closeTab.tip", "Sekmeyi kapat", "Close tab");
        put("scan.run.rerun.tip", "Bu taramayı yeniden çalıştır (yeni sekmede)", "Re-run this scan (in a new tab)");
        put("scan.run.rerun.title", "Yeniden Çalıştır", "Re-run");
        put("scan.run.rerun.running", "Bu çalıştırma hâlâ sürüyor — bitince yeniden çalıştırın.",
                                      "This run is still in progress — re-run it when it finishes.");
        put("scan.run.rerun.unsupported", "Bu sekme yeniden çalıştırmayı desteklemiyor.",
                                          "This tab does not support re-running.");

        // ---- Settings: language selector (rest of SettingsPanel migrates in a later phase) ----
        put("settings.language.label", "Dil / Language", "Language / Dil");
        put("settings.language.tip", "Arayüz dili. Değişiklik anında uygulanır.",
                                     "Interface language. Applied immediately.");
        put("lang.tr", "Türkçe", "Türkçe");
        put("lang.en", "English", "English");

        // ---- live connection-test dialog (SettingsPanel.LiveTestDialog) ----
        put("settings.live.title", "Bağlantı Testi", "Connection Test");
        put("settings.live.starting", "Test başlatılıyor…", "Starting test…");
        put("settings.live.checking.models", "API erişilebilirliği kontrol ediliyor…", "Checking API reachability…");
        put("settings.live.checking.selected", "Seçili model test ediliyor: {0}", "Testing selected model: {0}");
        put("settings.live.searching", "Çalışan alternatif modeller aranıyor…", "Searching for working alternative models…");
        put("settings.live.trying", "Deneniyor: {0}", "Trying: {0}");
        put("settings.live.workinglist", "Seçili model (yanıt + süre):", "Selected model (response + time):");
        put("settings.live.probing.parallel", "{0} model aynı anda test ediliyor (yavaş modeller yüklenebilir, 60sn'ye kadar)…", "Testing {0} models in parallel (slow models may be loading, up to 60s)…");
        put("settings.live.progress", "{0}/{1} model sonuçlandı · diğerleri bekleniyor…", "{0}/{1} models done · waiting for the rest…");
        put("settings.live.pickworking", "Bu model çalışmıyor (✗). Listeden 🛡 puanlı (çalışan) bir model seçin.", "This model isn't working (✗). Pick a 🛡-scored (working) model from the list.");
        put("settings.live.seclegend", "🛡 Güvenlik puanı (10 = en güvenli)",
                                       "🛡 Security score (10 = most secure)");
        put("settings.live.use", "Bu modeli kullan", "Use this model");
        put("settings.live.retry", "Tekrar Dene", "Retry");
        put("settings.live.close", "Kapat", "Close");
        put("settings.live.selectedok", "✓ Seçili model çalışıyor: {0} ({1} ms)", "✓ Selected model works: {0} ({1} ms)");
        put("settings.live.selectedfail", "✗ Seçili model çalışmadı: {0}\n  {1}", "✗ Selected model failed: {0}\n  {1}");
        put("settings.live.gw.ok", "✓ Bağlantı başarılı: {0} ({1} ms)", "✓ Connection OK: {0} ({1} ms)");
        put("settings.live.pick", "Seçili model ({0}) çalışmadı. Aşağıdan çalışan bir model seçip 'Bu modeli kullan'a basın:",
                                  "Selected model ({0}) failed. Pick a working one below and click 'Use this model':");
        put("settings.live.none", "Hiçbir model yanıt vermedi ({0} dahil). API anahtarını, uç noktayı ve ağ erişimini kontrol edin.",
                                  "No model responded (including {0}). Check the API key, endpoint and network access.");
        put("settings.live.failed", "Bağlantı başarısız: {0}", "Connection failed: {0}");

        // ===================================================================
        //  Phase 2 — bulk workflow migration (2026-06-22): SettingsPanel,
        //  FindingsPanel, AssistantPanel, AuthMatrixPanel, DetectionRunView, dialogs.
        // ===================================================================
        // ---- SettingsPanel.java (184) ----
        put("settings.title", "Ayarlar", "Settings");
        put("settings.advanced.toggle", "🔧 Gelişmiş Ayarlar", "🔧 Advanced Settings");
        put("settings.api.title", "API Yapılandırması", "API Configuration");
        put("settings.api.provider", "API Sağlayıcı:", "API Provider:");
        put("settings.api.provider.tip", "API sağlayıcı seçin", "Select API provider");
        put("settings.provider.hosted", "Barındırılan API (API anahtarı)", "Hosted API (API key)");
        put("settings.provider.local", "Yerel LLM", "Local LLM");
        put("settings.provider.gateway", "Kurumsal Gateway", "Enterprise Gateway");
        put("settings.api.preset", "Hazır Ayar:", "Preset:");
        put("settings.api.preset.tip", "Sağlayıcıyı seçer: temel URL'yi doldurur, istek biçimini ve anahtar başlığını ayarlar (OpenAI, Anthropic, Gemini, Azure, OpenRouter, Mistral, LiteLLM, vLLM…)", "Picks the provider: fills the base URL and sets the request format and key header (OpenAI, Anthropic, Gemini, Azure, OpenRouter, Mistral, LiteLLM, vLLM…)");
        put("settings.api.redact", "Buluta göndermeden önce gizli verileri maskele", "Mask secrets before sending to the cloud");
        put("settings.api.redact.tip", "Authorization/Cookie değerleri, JWT, API anahtarları, TCKN, IBAN ve kart numaraları istem buluta gitmeden önce yer tutucuyla değiştirilir; yanıtta geri konur.", "Authorization/Cookie values, JWTs, API keys, national IDs, IBANs and card numbers are replaced with placeholders before the prompt leaves, and put back in the answer.");
        put("settings.api.endpoint", "API Uç Noktası:", "API Endpoint:");
        put("settings.api.endpoint.tip", "Sağlayıcının temel URL'si (ör. https://api.anthropic.com/v1, https://openrouter.ai/api/v1)", "Provider base URL (e.g. https://api.anthropic.com/v1, https://openrouter.ai/api/v1)");
        put("settings.api.key", "API Anahtarı:", "API Key:");
        put("settings.api.key.tip", "API anahtarınız (sağlayıcı gerektiriyorsa)", "Your API key (if the provider requires one)");
        put("settings.api.model", "Model:", "Model:");
        put("settings.api.model.tip", "AI modeli seçin veya özel model adı girin", "Select AI model or enter custom model name");
        put("settings.api.model.refresh.tip", "Kullanılabilir modelleri API'den yenile", "Refresh available models from API");
        put("settings.api.timeout", "Zaman aşımı (saniye):", "Timeout (seconds):");
        put("settings.gateway.title", "Gateway API Ayarları", "Gateway API Settings");
        put("settings.gateway.username", "Kullanıcı Adı:", "Username:");
        put("settings.gateway.username.tip", "Gateway API kullanıcı adı", "Gateway API username");
        put("settings.gateway.password", "Parola:", "Password:");
        put("settings.gateway.password.tip", "Gateway API parolası", "Gateway API password");
        put("settings.gateway.clientid", "İstemci Kimliği:", "Client ID:");
        put("settings.gateway.clientid.tip", "Gateway API istemci kimliği", "Gateway API client ID");
        put("settings.gateway.clientsecret", "İstemci Sırrı:", "Client Secret:");
        put("settings.gateway.clientsecret.tip", "Gateway API istemci sırrı", "Gateway API client secret");
        put("settings.gateway.subject", "İstenen Özne:", "Requested Subject:");
        put("settings.gateway.subject.tip", "Gateway API istenen öznesi", "Gateway API requested subject");
        put("settings.gateway.url", "Gateway URL:", "Gateway URL:");
        put("settings.gateway.url.tip", "Gateway'in sohbet uç noktası (tam URL)", "The gateway's chat endpoint (full URL)");
        put("settings.gateway.tokenurl", "Token URL:", "Token URL:");
        put("settings.gateway.tokenurl.tip", "OAuth token uç noktası (token-exchange), ör. https://sso.example.com/realms/x/protocol/openid-connect/token", "OAuth token endpoint (token exchange), e.g. https://sso.example.com/realms/x/protocol/openid-connect/token");
        put("settings.local.title", "Yerel AI Modeli Ayarları", "Local AI Model Settings");
        put("settings.local.preset", "Yerel Hazır Ayar:", "Local Preset:");
        put("settings.local.preset.tip", "Yaygın yerel model sunucuları için hızlı hazır ayarlar (Ollama, LM Studio, llama.cpp, vLLM, LiteLLM)", "Quick presets for common local model servers (Ollama, LM Studio, llama.cpp, vLLM, LiteLLM)");
        put("settings.local.endpoint", "Yerel Uç Nokta:", "Local Endpoint:");
        put("settings.local.endpoint.tip", "OpenAI uyumlu temel URL, örn. http://localhost:11434/v1", "OpenAI-compatible base URL, e.g. http://localhost:11434/v1");
        put("settings.local.model", "Yerel Model:", "Local Model:");
        put("settings.local.model.tip", "Yerel model adı (örn. qwen2.5-coder:7b) veya yenile'ye tıklayın", "Local model name (e.g. qwen2.5-coder:7b) or click refresh");
        put("settings.local.model.refresh.tip", "Kullanılabilir modelleri yerel sunucudan yenile", "Refresh available models from local server");
        put("settings.local.key", "API Anahtarı (isteğe bağlı):", "API Key (optional):");
        put("settings.local.key.tip", "Ollama/llama.cpp için boş bırakın; LM Studio için herhangi bir değer", "Leave empty for Ollama/llama.cpp; any value for LM Studio");
        put("settings.local.thinking", "Modelin \"düşünmesine\" izin ver (yavaş; yanıt boş dönebilir)", "Let the model \"think\" first (slow; the answer may come back empty)");
        put("settings.local.thinking.tip", "Kapalıyken yerel modelden düşünmeden yanıt vermesi istenir (reasoning_effort=none). Düşünme, yanıt için ayrılan token sınırından yer; qwen3 gibi modeller sınırın tamamını düşünmeye harcayıp boş yanıt döndürebilir.", "When off, the local model is asked to answer without thinking (reasoning_effort=none). Thinking counts against the reply token limit; models such as qwen3 can spend all of it reasoning and return an empty answer.");
        put("settings.local.info", "Yerel modeller için API anahtarı gerekmez. localhost için düz http'ye izin verilir.", "No API key needed for local models. Plain http is allowed for localhost.");
        put("settings.scan.title", "🔍 Tarama Yapılandırması", "🔍 Scan Configuration");
        put("settings.scan.autoscan", "Yakalanan istekleri otomatik tara", "Auto-scan intercepted requests");
        put("settings.scan.usescope", "Yalnızca Burp kapsamındaki URL'leri tara", "Only scan URLs in Burp scope");
        put("settings.scan.marker", "Tarama trafiğini tanımlama başlığıyla imzala (sorumlu test)", "Tag scan traffic with an identifying header (responsible testing)");
        put("settings.scan.marker.tip", "AppSecHunter'ın hedefe gönderdiği her isteğe bir tanımlama başlığı ekler; böylece mavi takım yetkili tarama trafiğini gerçek saldırıdan ayırabilir.", "Adds an identifying header to every request AppSecHunter sends to the target, so the blue team can tell authorized scan traffic from a real attack.");
        put("settings.scan.confidence", "Minimum Güven Eşiği:", "Minimum Confidence Threshold:");
        put("settings.filters.title", "🔧 İstek Filtreleri", "🔧 Request Filters");
        put("settings.filters.static", "Statik dosyaları filtrele (.js, .css, .jpg, .png, vb.)", "Filter static files (.js, .css, .jpg, .png, etc.)");
        put("settings.filters.cdn", "CDN isteklerini filtrele", "Filter CDN requests");
        put("settings.filters.analytics", "Analitik/izleme isteklerini filtrele", "Filter analytics/tracking requests");
        put("settings.filters.social", "Sosyal medya gömülerini filtrele", "Filter social media embeds");
        put("settings.filters.options", "OPTIONS isteklerini filtrele", "Filter OPTIONS requests");
        put("settings.filters.custom", "Filtrelenecek özel URL desenleri (her satıra bir tane):", "Custom URL patterns to filter (one per line):");
        put("settings.vuln.title", "🛡️ Kontrol Edilecek Zafiyet Türleri", "🛡️ Vulnerability Types to Check");
        put("settings.vuln.sqli", "SQL Enjeksiyonu", "SQL Injection");
        put("settings.vuln.xss", "Siteler Arası Betik Çalıştırma (XSS)", "Cross-Site Scripting (XSS)");
        put("settings.vuln.idor", "Güvensiz Doğrudan Nesne Referansı (IDOR)", "Insecure Direct Object Reference (IDOR)");
        put("settings.vuln.ssrf", "Sunucu Taraflı İstek Sahteciliği (SSRF)", "Server-Side Request Forgery (SSRF)");
        put("settings.vuln.lfi", "Yerel Dosya Dahil Etme (LFI)", "Local File Inclusion (LFI)");
        put("settings.vuln.cmdinj", "Komut Enjeksiyonu", "Command Injection");
        put("settings.dynamic.title", "⚡ Dinamik Test (Aktif Tarama)", "⚡ Dynamic Testing (Active Scanning)");
        put("settings.dynamic.desc", "Bu testler uygulamayı aktif olarak yoklar. Yalnızca yetkili hedeflerde kullanın.", "These tests actively probe the application. Use only on authorized targets.");
        put("settings.dynamic.bizlogic", "İş Mantığı Testi (Fiyat, Miktar, Kupon İstismarı)", "Business Logic Testing (Price, Quantity, Coupon Abuse)");
        put("settings.dynamic.idor", "IDOR Testi (Sıralı ID'ler, UUID'ler, Base64, Hash'ler)", "IDOR Testing (Sequential IDs, UUIDs, Base64, Hashes)");
        put("settings.dynamic.jwt", "JWT Testi (Algoritma Karışıklığı, None Algoritması, İddialar)", "JWT Testing (Algorithm Confusion, None Algorithm, Claims)");
        put("settings.dynamic.waf", "WAF Tespiti ve Atlatma (Tespit edildiğinde otomatik hız sınırlama)", "WAF Detection & Evasion (Auto-throttle on detection)");
        put("settings.dynamic.usage", "Nasıl kullanılır: İsteğe sağ tıklayın → \"⚡ Run Dynamic Tests\"", "How to use: Right-click request → \"⚡ Run Dynamic Tests\"");
        put("settings.aifeatures.title", "🤖 AI Destekli Özellikler", "🤖 AI-Powered Features");
        put("settings.aifeatures.desc", "Tarama doğruluğunu artıran ve yanlış pozitifleri azaltan gelişmiş AI özellikleri.", "Advanced AI features that enhance scanning accuracy and reduce false positives.");
        put("settings.aifeatures.context", "AI Bağlam Analizi (Teknoloji yığını, framework, veritabanını otomatik algıla)", "AI Context Analysis (Auto-detect tech stack, framework, database)");
        put("settings.aifeatures.smartpayloads", "Akıllı Payload Üretimi (Teknolojiye özel payload'lar)", "Smart Payload Generation (Technology-specific payloads)");
        put("settings.aifeatures.fpfilter", "AI Yanlış Pozitif Filtresi (Bulguları AI ile doğrula)", "AI False Positive Filter (Verify findings with AI)");
        put("settings.engine.title", "⚡ Tespit Motoru (Hızlı Aktif Tarama)", "⚡ Detection Engine (Fast Active Scan)");
        put("settings.engine.fastmodel.enabled", "Motor için ayrı bir hızlı model kullan", "Use a separate fast model for the engine");
        put("settings.engine.fastmodel", "Hızlı model (boş = ana):", "Fast model (blank = main):");
        put("settings.engine.maxtokens", "Motor maksimum token:", "Engine max tokens:");
        put("settings.engine.parallel", "Paralel istek:", "Parallel requests:");
        put("settings.engine.sitelimit", "Site/Geçmiş tarama girdi (uç) limiti:", "Site/History scan entry (endpoint) limit:");
        put("settings.engine.reqpermin", "Dakikada maks istek (WAF/FW koruması):", "Max requests/min (WAF/FW guard):");
        put("settings.engine.modules", "Modüller (OWASP):", "Modules (OWASP):");
        put("settings.engine.mod.idor", "IDOR / Nesne Erişimi (A01)", "IDOR / Object Access (A01)");
        put("settings.engine.mod.access", "Bozuk Erişim Denetimi / Kimlik doğrulama atlatma (A01)", "Broken Access Control / Auth bypass (A01)");
        put("settings.engine.mod.injection", "Enjeksiyon: SQLi / XSS / Traversal (A03)", "Injection: SQLi / XSS / Traversal (A03)");
        put("settings.engine.mod.misconfig", "Güvenlik Yanlış Yapılandırması / CORS / başlıklar (A05)", "Security Misconfiguration / CORS / headers (A05)");
        put("settings.engine.mod.ssrf", "SSRF / Açık Yönlendirme (A10)", "SSRF / Open Redirect (A10)");
        put("settings.engine.aggressive.title", "⚠️ Agresif / Müdahaleci testler (tarama başına onaylı):", "⚠️ Aggressive / Intrusive tests (confirmed per scan):");
        put("settings.engine.aggressive.warn", "Hesapları kilitleyebilir, dosya yükleyebilir veya iç ana bilgisayarlara ulaşabilir. Yalnızca yetkili hedeflerde kullanın.", "May lock accounts, upload files, or reach internal hosts. Use only on authorized targets.");
        put("settings.engine.agg.brute", "Oturum Açma Kaba Kuvvet (A07)", "Login Brute Force (A07)");
        put("settings.engine.agg.upload", "Dosya Yükleme (A04/A05)", "File Upload (A04/A05)");
        put("settings.engine.agg.ssrf", "Aktif SSRF (localhost / bulut meta verisi)", "Active SSRF (localhost / cloud metadata)");
        put("settings.engine.agg.cmdtiming", "Komut Enjeksiyonu (zamanlama)", "Command Injection (timing)");
        put("settings.engine.deepai", "Derin AI geçişi (daha yavaş; tüm hat üzerinde ek AI analizi)", "Deep AI pass (slower; extra AI analysis on full pipeline)");
        put("settings.agent.title", "🤖 AI Pentester (ajan ReAct):", "🤖 AI Pentester (agentic ReAct):");
        put("settings.agent.movedNote",
                "🤖 AI Pentester ayarları ve 🔐 Login profilleri artık “Yetki Matrisi” sekmesindeki “🔐 Login Profilleri” butonunda.",
                "🤖 AI Pentester settings and 🔐 Login profiles are now under the “🔐 Login Profiles” button on the “Authorization Matrix” tab.");
        put("settings.agent.maxsteps", "Ajan maksimum adım:", "Agent max steps:");
        put("settings.agent.model", "Ajan modeli (boş = motor):", "Agent model (blank = engine):");
        put("settings.agent.login.label", "Login profilleri (otomatik taze oturum) — JSON dizisi:", "Login profiles (automatic fresh session) — JSON array:");
        put("settings.agent.login.tip", "Her rol için login reçetesi; access-control taramasından önce login olup taze token alınır.", "Login recipe for each role; logs in and obtains a fresh token before the access-control scan.");
        put("settings.agent.login.help", "Örnek: [{\"roleName\":\"user1\",\"loginUrl\":\"https://host/rest/user/login\",\"bodyTemplate\":\"{\\\"email\\\":\\\"{user}\\\",\\\"password\\\":\\\"{pass}\\\"}\",\"username\":\"a@b.com\",\"password\":\"pass\",\"tokenJsonPath\":\"authentication.token\"}]\nPlaceholder: {user}/{pass} → bodyTemplate; {token} → authValueTemplate (örn. \"Bearer {token}\"). Token için tokenJsonPath (nokta yolu) veya tokenRegex (grup 1).", "Example: [{\"roleName\":\"user1\",\"loginUrl\":\"https://host/rest/user/login\",\"bodyTemplate\":\"{\\\"email\\\":\\\"{user}\\\",\\\"password\\\":\\\"{pass}\\\"}\",\"username\":\"a@b.com\",\"password\":\"pass\",\"tokenJsonPath\":\"authentication.token\"}]\nPlaceholder: {user}/{pass} → bodyTemplate; {token} → authValueTemplate (e.g. \"Bearer {token}\"). For the token use tokenJsonPath (dot path) or tokenRegex (group 1).");
        put("settings.agent.login.testbtn", "🔑 Login profillerini test et", "🔑 Test login profiles");
        put("settings.agent.usesessions", "Kayıtlı çoklu oturum kimliklerini kullan (IDOR/BOLA/yetki yükseltme tekrarı)", "Use saved multi-session identities (IDOR/BOLA/privesc replay)");
        put("settings.agent.focus.access", "Odak: Bozuk erişim denetimi / IDOR / BOLA", "Focus: Broken access control / IDOR / BOLA");
        put("settings.agent.focus.biz", "Odak: İş mantığı ve iş akışı istismarı", "Focus: Business logic & workflow abuse");
        put("settings.agent.focus.auth", "Odak: Kimlik doğrulama / JWT atlatma", "Focus: Auth / JWT bypass");
        put("settings.agent.focus.chain", "Odak: Çok adımlı saldırı zincirleri", "Focus: Multi-step attack chains");
        put("settings.agent.rawreq", "⚠️ Ham istek geçersiz kılmaya izin ver (gelişmiş; kapalı = güvenli)", "⚠️ Allow raw-request override (advanced; off = safe)");
        put("settings.ambient.title", "🛰️ Ortam Güvenlik Yardımcısı:", "🛰️ Ambient Security Copilot:");
        put("settings.ambient.warn", "Otonom avlama, yetkili hedeflerde arka planda otomatik istek gönderir. Yalnızca kapsamdaki / izinli sistemlerde kullanın.", "Autonomous hunting automatically sends background requests on authorized targets. Use only on in-scope / authorized systems.");
        put("settings.ambient.passive", "Pasif triyaj (trafiği izle, fırsatları öner)", "Passive triage (watch traffic, suggest opportunities)");
        put("settings.ambient.hunter", "⚠️ Otonom arka plan avcısı (kendiliğinden test gönderir)", "⚠️ Autonomous background hunter (sends tests on its own)");
        put("settings.ambient.scopeonly", "Yalnızca Burp kapsamı içinde otonom çalış", "Run autonomously only within Burp scope");
        put("settings.ambient.sharelimiter", "Hız limitini manuel taramalarla paylaş (global RPS)", "Share rate limit with manual scans (global RPS)");
        put("settings.ambient.minscore", "Fırsat eşik skoru (min):", "Opportunity threshold score (min):");
        put("settings.ambient.concurrency", "Avcı eşzamanlılık:", "Hunter concurrency:");
        put("settings.ambient.tokenbudget", "Token bütçesi (0 = sınırsız):", "Token budget (0 = unlimited):");
        put("settings.ambient.timebudget", "Süre bütçesi dk (0 = sınırsız):", "Time budget min (0 = unlimited):");
        put("settings.ambient.routermode", "Playbook yönlendirici modu:", "Playbook router mode:");

        // Agent control (Burp AI style)
        put("settings.agentctl.title", "AI ajan kontrolü", "AI agent control");
        put("settings.agentctl.mode", "Kontrol modu:", "Control mode:");
        put("settings.agentctl.mode.manual", "Manuel: her isteği sor", "Manual: ask before every request");
        put("settings.agentctl.mode.smart", "Akıllı: okumalar otomatik, değişiklik yapanları sor",
                "Smart: reads go out, ask before anything that can change state");
        put("settings.agentctl.mode.autonomous", "Otonom: izin verilen her isteği gönder",
                "Autonomous: send every allowed request");
        put("settings.agentctl.mode.tip",
                "Ajanın sormadan ne kadar ileri gideceği. Kapsam ve güvenlik kontrolleri her modda geçerli; "
                        + "arka plan avcısı hiçbir zaman soru sormaz, onay gerektiren isteği göndermez.",
                "How far the agent goes without asking. Scope and safety checks apply in every mode; the "
                        + "background hunter never asks and does not send a request that needs approval.");
        put("settings.agentctl.effort", "Efor seviyesi:", "Effort level:");
        put("settings.agentctl.effort.low", "Düşük (adım bütçesinin yarısı)", "Low (half the step budget)");
        put("settings.agentctl.effort.medium", "Orta (adım bütçesi)", "Medium (the step budget)");
        put("settings.agentctl.effort.high", "Yüksek (adım bütçesinin iki katı)", "High (twice the step budget)");
        put("settings.agentctl.effort.tip",
                "Ajanın bir uç noktada kaç adım atacağını ölçekler. Yüksek efor daha çok model çağrısı ve istek demek.",
                "Scales how many steps the agent takes on one endpoint. High effort means more model calls "
                        + "and more requests.");
        put("settings.agentctl.send", "İstek gönderme aracı:", "Send-request tool:");
        put("settings.agentctl.replay", "Başka oturumla tekrar aracı:", "Replay-as-session tool:");
        put("settings.agentctl.policy.mode", "Modu izle", "Follow the mode");
        put("settings.agentctl.policy.ask", "Her zaman sor", "Always ask");
        put("settings.agentctl.policy.auto", "Sormadan gönder", "Send without asking");
        put("settings.agentctl.policy.off", "Kapalı", "Off");
        put("settings.agentctl.policy.tip",
                "Bu araç için kontrol modunu geçersiz kılar. Kapsam ve güvenlik kontrolleri yine uygulanır.",
                "Overrides the control mode for this tool. Scope and safety checks still apply.");
        put("settings.agentctl.sitemap", "Ajanın isteklerini Site map'e yorumla ekle",
                "Add the agent's requests to the site map with a comment");
        put("settings.agentctl.sitemap.tip",
                "Senin başlattığın ajan çalışmalarındaki her istek, 'AppSec Hunter agent' yorumu ve mavi "
                        + "vurguyla Burp Site map'ine eklenir; Repeater'a gönderip tekrar edebilirsin.",
                "Every request from an agent run you started is added to Burp's site map with an "
                        + "'AppSec Hunter agent' comment and a cyan highlight, ready to send to Repeater.");
        put("settings.skills.title", "Ajan becerileri", "Agent skills");
        put("settings.skills.bundled", "Hazır beceriler: {0}.", "Bundled skills: {0}.");
        put("settings.skills.load", "Kendi becerilerimi klasörden yükle", "Load my own skills from a folder");
        put("settings.skills.load.tip",
                "Klasördeki her .md dosyası bir beceridir; aynı id'li hazır beceriyi değiştirir. Dosyadaki 'when:' "
                        + "satırı becerinin hangi isteklerde çalışacağını söyler. Değişiklik bir sonraki taramada geçerli olur.",
                "Each .md file in the folder is a skill; one with the same id replaces the bundled skill. The "
                        + "file's 'when:' line says which requests it runs on. Changes apply from the next scan.");
        put("settings.skills.dir", "Beceri klasörü:", "Skills folder:");
        put("settings.skills.example", "Örnek beceri oluştur", "Create an example skill");
        put("settings.skills.example.tip", "Klasöre düzenleyebileceğin bir my-skill.md şablonu yazar.",
                "Writes a my-skill.md template you can edit into the folder.");
        put("settings.skills.example.done", "Şablon yazıldı: {0}", "Template written: {0}");
        put("settings.skills.example.exists", "Bu dosya zaten var, üzerine yazılmadı: {0}",
                "This file already exists and was not overwritten: {0}");
        put("settings.skills.example.failed", "Şablon yazılamadı: {0}", "Could not write the template: {0}");
        put("agent.approve.title", "AI ajanı bir istek göndermek istiyor", "The AI agent wants to send a request");
        put("agent.approve.host", "Host:", "Host:");
        put("agent.approve.tool", "Araç:", "Tool:");
        put("agent.approve.why", "Neden:", "Why:");
        put("agent.approve.kind.read", "salt-okunur", "read-only");
        put("agent.approve.kind.write", "durumu değiştirebilir", "can change state");
        put("agent.approve.once", "Gönder", "Send");
        put("agent.approve.all", "Bu çalışmada hepsini gönder", "Send all in this run");
        put("agent.approve.deny", "Reddet", "Deny");
        put("agent.approve.stop", "Çalışmayı durdur", "Stop the run");
        put("settings.scan.heuristic", "Deterministik (heuristik) modül taraması — varsayılan KAPALI, sadece AI", "Deterministic (heuristic) module scan — default OFF, AI-only");
        // --- Ayar açıklamaları (fare-üstü tooltip'ler) ---
        put("settings.engine.fastmodel.enabled.tip",
                "Açıkken motorun AI yardımcıları ana ajan modeli yerine aşağıdaki hızlı modeli kullanır (daha hızlı, daha ucuz).",
                "When on, the engine's AI helpers use the fast model below instead of the main agent model (faster, cheaper).");
        put("settings.engine.fastmodel.tip",
                "Motorun kullanacağı hızlı modelin adı. Boş bırakılırsa ana model kullanılır.",
                "Name of the fast model the engine uses. Leave empty to use the main model.");
        put("settings.engine.maxtokens.tip",
                "Motor-içi AI çağrılarının üretebileceği maksimum token. Düşük = daha hızlı/ucuz ama daha kısa yanıt.",
                "Max tokens the engine's in-scan AI calls may generate. Lower = faster/cheaper but shorter answers.");
        put("settings.engine.parallel.tip",
                "Deterministik taramada aynı anda gönderilen probe sayısı. Düşük = hedefe nazik (WAF/FW riski azalır), yüksek = hızlı. Varsayılan 2.",
                "Number of probes sent at once in the deterministic scan. Lower = gentler on the target (less WAF/FW risk), higher = faster. Default 2.");
        put("settings.engine.sitelimit.tip",
                "Bir site/geçmiş taramasında işlenecek maksimum benzersiz uç (endpoint) sayısı. Yalnız id'de farklılaşan tekrarlar şablon olarak tekilleştirilir. Varsayılan 60.",
                "Max unique endpoints processed per site/history scan. Repeats that differ only by id are de-duplicated by template. Default 60.");
        put("settings.engine.reqpermin.tip",
                "Tüm tarama yollarının paylaştığı dakika başına TOPLAM istek tavanı. Firewall'un dakikalık oturum sınırının (genelde 200-300) güvenle altında tutar; aşılınca istekler bekletilip zamana yayılır. Varsayılan 100.",
                "Hard per-minute TOTAL request ceiling shared by all scan paths. Stays safely below the firewall's sessions/min limit (usually 200-300); excess requests are delayed and spread over time. Default 100.");
        put("settings.ambient.minscore.tip",
                "Otonom avcının bir ucu test etmeye değer sayması için gereken minimum fırsat skoru. Yüksek = daha seçici (daha az arka plan trafiği).",
                "Minimum opportunity score for the autonomous hunter to test an endpoint. Higher = more selective (less background traffic).");
        put("settings.ambient.concurrency.tip",
                "Aynı anda çalışan paralel AI ajan sayısı. Düşük = hedefe nazik (WAF/FW riski azalır). Varsayılan 2.",
                "Number of parallel AI agents running at once. Lower = gentler on the target (less WAF/FW risk). Default 2.");
        put("settings.ambient.tokenbudget.tip",
                "Bir site taraması için harcanabilecek toplam AI token tavanı. 0 = sınırsız. Bütçe dolunca tarama durur.",
                "Total AI token ceiling for one site scan. 0 = unlimited. The scan stops when the budget is exhausted.");
        put("settings.ambient.timebudget.tip",
                "Bir site taramasının maksimum süresi (dakika). 0 = sınırsız. Süre dolunca tarama durur.",
                "Maximum duration of one site scan in minutes. 0 = unlimited. The scan stops when time runs out.");
        put("settings.ambient.routermode.tip",
                "Her uçta hangi AI playbook'larının çalışacağını belirler. 'ai' = LLM ilgili 1-3'ü seçer (önerilen, en az istek). 'heuristic' = sinyal eşleşenler. 'all' = hepsi (en çok istek).",
                "Decides which AI playbooks run per endpoint. 'ai' = the LLM picks the relevant 1-3 (recommended, fewest requests). 'heuristic' = signal-matched ones. 'all' = every playbook (most requests).");
        put("settings.scan.heuristic.tip",
                "Açıkken AI'nın yanında deterministik modül taraması da çalışır (IDOR/misconfig/header/SSRF vb. — daha kapsamlı ama saldırı-şekilli probe'lar WAF'ı tetikleyebilir). Kapalı (varsayılan) = sadece AI tabanlı tarama.",
                "When on, the deterministic module scan runs alongside AI (IDOR/misconfig/headers/SSRF etc. — more thorough, but attack-shaped probes can trip a WAF). Off (default) = AI-based scanning only.");
        put("settings.action.save", "Ayarları Kaydet", "Save Settings");
        put("settings.action.test", "Bağlantıyı Test Et", "Test Connection");
        put("settings.action.reset", "Varsayılanlara Sıfırla", "Reset to Defaults");
        put("settings.action.cleardb", "🗑️ Veritabanını Temizle", "🗑️ Clear Database");
        put("settings.mode.label", "Mod:", "Mode:");
        put("settings.mode.safe", "🛡️ Güvenli", "🛡️ Safe");
        put("settings.mode.balanced", "⚖️ Dengeli", "⚖️ Balanced");
        put("settings.mode.aggressive", "🔥 Agresif", "🔥 Aggressive");
        put("settings.mode.safe.tip", "Salt-okunur tespit; durum-değiştiren / agresif testler kapalı.", "Read-only detection; state-changing / aggressive tests off.");
        put("settings.mode.balanced.tip", "Tüm tespit modülleri açık; agresif (brute/upload/aktif-SSRF/cmd) kapalı.", "All detection modules on; aggressive (brute/upload/active-SSRF/cmd) off.");
        put("settings.mode.aggressive.tip", "Agresif + durum-değiştiren testler AÇIK — YALNIZCA izole test ortamı!", "Aggressive + state-changing tests ON — ISOLATED test environment ONLY!");
        put("settings.mode.applied", "Mod uygulandı: {0}", "Mode applied: {0}");
        put("settings.mode.applied.aggressive", "🔥 Agresif — durum-değiştiren testler AÇIK (yalnız izole test ortamı!)", "🔥 Aggressive — state-changing tests ON (isolated test environment only!)");
        put("settings.mode.applied.balanced", "⚖️ Dengeli — tüm tespit modülleri, agresif KAPALI", "⚖️ Balanced — all detection modules, aggressive OFF");
        put("settings.mode.applied.safe", "🛡️ Güvenli — salt-okunur tespit, agresif KAPALI", "🛡️ Safe — read-only detection, aggressive OFF");
        put("settings.mode.applied.title", "Mod", "Mode");
        put("settings.usage.title", "🤖 AI Kullanımı (Token İstatistikleri)", "🤖 AI Usage (Token Statistics)");
        put("settings.usage.calls", "Toplam AI çağrısı:", "Total AI calls:");
        put("settings.usage.tokens", "Toplam token:", "Total tokens:");
        put("settings.usage.prompt", "   • Prompt (girdi):", "   • Prompt (input):");
        put("settings.usage.completion", "   • Completion (çıktı):", "   • Completion (output):");
        put("settings.usage.cache", "Cache'den (ücretsiz):", "From cache (free):");
        put("settings.usage.since", "Sayım başlangıcı:", "Counting since:");
        put("settings.usage.refresh", "🔄 Yenile", "🔄 Refresh");
        put("settings.usage.reset", "Sıfırla", "Reset");
        put("settings.usage.reset.confirm", "AI kullanım sayaçları sıfırlansın mı?", "Reset AI usage counters?");
        put("settings.usage.reset.confirm.title", "Onay", "Confirm");
        put("settings.usage.note", "Not: Site/Geçmiş taraması AI kullanmaz (0 token). Token harcaması yalnızca \"Dynamic Tests\" / Detection Pipeline akışındadır.", "Note: Site/History scan does not use AI (0 tokens). Token spending occurs only in the \"Dynamic Tests\" / Detection Pipeline flow.");
        put("settings.usage.errors", "({0} hata)", "({0} errors)");
        put("settings.usage.value.tokens", "{0} token", "{0} tokens");
        put("settings.usage.value.calls", "{0} çağrı", "{0} calls");
        put("settings.usage.lastseen", "  →  son: {0}", "  →  last: {0}");
        put("settings.login.empty", "Geçerli profil bulunamadı. JSON dizisi formatını ve roleName/loginUrl alanlarını kontrol edin.", "No valid profile found. Check the JSON array format and the roleName/loginUrl fields.");
        put("settings.login.test.title", "Login Testi", "Login Test");
        put("settings.login.token", "token: {0}", "token: {0}");
        put("settings.login.error", "HATA: {0}", "ERROR: {0}");
        put("settings.login.results.title", "Login Testi Sonuçları", "Login Test Results");
        // --- Login profile wizard (build from a captured request instead of hand-written JSON) ---
        put("settings.agent.login.easyhint",
                "Elle JSON yazmanıza gerek yok. Hedefe tarayıcıdan bir kez login olun (Burp proxy açıkken), sonra aşağıdaki butonla o login isteğini seçin — profil otomatik oluşturulur.",
                "No need to hand-write JSON. Log in to the target once from your browser (with Burp proxy on), then use the button below to pick that login request — the profile is built automatically.");
        put("settings.agent.login.wizardbtn",
                "🧩 Kolay ekle — Proxy history'den login profili oluştur",
                "🧩 Easy add — build a login profile from proxy history");
        put("settings.agent.login.advlabel",
                "Gelişmiş / elle düzenleme (JSON dizisi):",
                "Advanced / manual editing (JSON array):");
        put("login.wizard.title", "Login Profili Oluştur", "Build Login Profile");
        put("login.wizard.intro",
                "1) “Proxy history'den otomatik doldur” ile uygulamanın login isteğini seçin → alanlar kendiliğinden dolar.\n2) “Test et” ile doğrulayın (token yolu boşsa otomatik bulunur).\n3) “Ekle” ile kaydedin. Kaydet'e basmayı unutmayın.",
                "1) Use “Auto-fill from proxy history” and pick the app's login request → fields fill themselves.\n2) Click “Test” to verify (the token path is auto-detected if left blank).\n3) Click “Add” to save it. Don't forget to press Save afterwards.");
        put("login.wizard.capture", "📜 Proxy history'den otomatik doldur", "📜 Auto-fill from proxy history");
        put("login.wizard.nohistory",
                "Proxy history boş. Önce hedefe tarayıcıdan login olun (Burp proxy açıkken), sonra tekrar deneyin.",
                "Proxy history is empty. Log in to the target from your browser first (with Burp proxy on), then try again.");
        put("login.wizard.pick.title", "Login isteğini seçin", "Pick the login request");
        put("login.wizard.pick.hint", "🔑 ile işaretliler login isteği gibi görünüyor (üstte).", "Entries marked 🔑 look like login requests (shown first).");
        put("login.wizard.captured",
                "✓ Form yakalanan istekten dolduruldu. Kontrol edin ve “Test et”e basın.",
                "✓ Form filled from the captured request. Review it and click “Test”.");
        put("login.wizard.captured.notoken",
                "✓ Form dolduruldu — ancak yanıtta token otomatik bulunamadı. “Test et”e basın (canlı yanıttan bulmaya çalışır) ya da Token JSON yolunu elle girin.",
                "✓ Form filled — but no token was auto-detected in the response. Click “Test” (it will try the live response) or enter the Token JSON path manually.");
        put("login.wizard.field.role", "Rol adı *", "Role name *");
        put("login.wizard.field.url", "Login URL *", "Login URL *");
        put("login.wizard.field.method", "Method", "Method");
        put("login.wizard.field.user", "Kullanıcı ({user})", "Username ({user})");
        put("login.wizard.field.pass", "Parola ({pass})", "Password ({pass})");
        put("login.wizard.field.body", "İstek gövdesi", "Request body");
        put("login.wizard.field.tokenpath", "Token JSON yolu", "Token JSON path");
        put("login.wizard.field.ctype", "Content-Type", "Content-Type");
        put("login.wizard.field.tokenregex", "Token regex (alternatif)", "Token regex (fallback)");
        put("login.wizard.field.authheader", "Auth header adı", "Auth header name");
        put("login.wizard.field.authvalue", "Auth değeri ({token})", "Auth value ({token})");
        put("login.wizard.advanced", "İleri düzey (genelde dokunmayın — Test edince otomatik bulunur):", "Advanced (usually leave as-is — auto-detected on Test):");
        put("login.wizard.test", "🔑 Test et", "🔑 Test");
        put("login.wizard.testing", "Test ediliyor…", "Testing…");
        put("login.wizard.ok", "Başarılı — token: {0}", "Success — token: {0}");
        put("login.wizard.detected", "Token yolu otomatik bulundu: {0}", "Token path auto-detected: {0}");
        put("login.wizard.add", "Ekle", "Add");
        put("login.wizard.needfields", "“Rol adı” ve “Login URL” zorunludur.", "“Role name” and “Login URL” are required.");
        put("login.wizard.added", "“{0}” eklendi. Değişikliği kalıcı yapmak için Ayarlar'da Kaydet'e basın.", "“{0}” added. Press Save in Settings to persist the change.");
        // ── Login-profile manager popup (opened from the Authorization Matrix tab) ──
        put("login.mgr.title", "Login Profilleri & AI Pentester", "Login Profiles & AI Pentester");
        put("login.mgr.intro",
                "Bu profiller her taramada TAZE oturum üretir (yetki matrisi / IDOR / BOLA için). Hedefe Burp proxy açıkken bir kez login olun, sonra “Ekle” ile o login isteğini seçin — profil otomatik oluşturulur. Elle JSON yazmanıza gerek yok.",
                "These profiles mint a FRESH session each scan (for the authorization matrix / IDOR / BOLA). Log in to the target once with Burp proxy on, then use “Add” to pick that login request — the profile is built automatically. No hand-written JSON needed.");
        put("login.mgr.profilesLabel", "Kayıtlı login profilleri:", "Saved login profiles:");
        put("login.mgr.col.role", "Rol", "Role");
        put("login.mgr.col.url", "Login URL", "Login URL");
        put("login.mgr.col.user", "Kullanıcı", "Username");
        put("login.mgr.col.token", "Token yolu", "Token path");
        put("login.mgr.add", "➕ Ekle (proxy history'den)", "➕ Add (from proxy history)");
        put("login.mgr.edit", "✏️ Düzenle", "✏️ Edit");
        put("login.mgr.delete", "🗑️ Sil", "🗑️ Delete");
        put("login.mgr.test", "🔑 Test et", "🔑 Test");
        put("login.mgr.advanced", "⚙️ Gelişmiş (JSON)", "⚙️ Advanced (JSON)");
        put("login.mgr.save", "💾 Kaydet", "💾 Save");
        put("login.mgr.close", "Kapat", "Close");
        put("login.mgr.saved", "Login profilleri kaydedildi.", "Login profiles saved.");
        put("login.mgr.empty", "Henüz login profili yok — “Ekle” ile başlayın.", "No login profiles yet — start with “Add”.");
        put("login.mgr.count", "{0} profil kayıtlı.", "{0} profile(s) saved.");
        put("login.mgr.selectRow", "Önce tablodan bir profil seçin.", "Select a profile from the table first.");
        put("login.mgr.deleteConfirm", "“{0}” profili silinsin mi?", "Delete profile “{0}”?");
        put("login.mgr.editor.new", "Login Profili — Yeni", "Login Profile — New");
        put("login.mgr.editor.edit", "Login Profili — Düzenle", "Login Profile — Edit");
        put("login.mgr.advanced.title", "Gelişmiş — JSON dizisi", "Advanced — JSON array");
        put("login.mgr.advanced.invalid", "Geçersiz JSON dizisi. Değişiklik uygulanmadı.", "Invalid JSON array. No changes applied.");
        put("login.mgr.unavailable", "Login profili yöneticisi şu an kullanılamıyor (eklenti tam yüklenmedi).", "The login-profile manager is unavailable right now (extension not fully loaded).");
        put("settings.save.success", "Ayarlar başarıyla kaydedildi!", "Settings saved successfully!");
        put("settings.save.error", "Ayarlar kaydedilirken hata: {0}", "Error saving settings: {0}");
        put("settings.dialog.error.title", "Hata", "Error");
        put("settings.dialog.success.title", "Başarılı", "Success");
        put("settings.dialog.copy", "Panoya Kopyala", "Copy to Clipboard");
        put("settings.dialog.copied", "Panoya kopyalandı!", "Copied to clipboard!");
        put("settings.dialog.close", "Kapat", "Close");
        put("settings.model.notworking.title", "Model Çalışmıyor", "Model Not Working");
        put("settings.model.notworking.none", "Seçili model '{0}' ÇALIŞMIYOR:\n  {1}\n\nÖnerilen modellerin hiçbiri de şu an yanıt vermedi.\nGateway'i / API anahtarını kontrol edin.", "Selected model '{0}' is NOT WORKING:\n  {1}\n\nNone of the recommended models responded either.\nCheck the gateway / API key.");
        put("settings.model.notworking.pick", "Seçili model '{0}' ÇALIŞMIYOR:\n  {1}\n\nÇalışan modeller (hız sırası) — birini seçin:", "Selected model '{0}' is NOT WORKING:\n  {1}\n\nWorking models (by speed) — pick one:");
        put("settings.model.notworking.pick.title", "Model Çalışmıyor — Çalışan Bir Model Seçin", "Model Not Working — Pick a Working Model");
        put("settings.model.updated", "Model '{0}' seçildi ve kaydedildi. ✓", "Model '{0}' selected and saved. ✓");
        put("settings.model.updated.title", "Model Güncellendi", "Model Updated");
        put("settings.conn.success.title", "Bağlantı Testi - Başarılı", "Connection Test - Success");
        put("settings.conn.success.gw", "Bağlantı Başarılı!\n\nUç Nokta: {0}\nYanıt Süresi: {1} ms\nKullanılabilir Model: {2}", "Connection Successful!\n\nEndpoint: {0}\nResponse Time: {1} ms\nAvailable Models: {2}");
        put("settings.conn.success.title2", "Bağlantı Testi - Başarılı", "Connection Test - Successful");
        put("settings.conn.success.model", "Bağlantı başarılı ✓\n\nUç Nokta: {0}\nKullanılabilir model sayısı: {1}\n\nSeçili model '{2}' ÇALIŞIYOR ({3} ms).", "Connection successful ✓\n\nEndpoint: {0}\nAvailable model count: {1}\n\nSelected model '{2}' is WORKING ({3} ms).");
        put("settings.conn.local.notworking", "Yerel model '{0}' ÇALIŞMIYOR:\n  {1}\n\nYerel sunucuyu (Ollama/LM Studio) ve model adını kontrol edin; modeli indirdiğinizden emin olun.", "Local model '{0}' is NOT WORKING:\n  {1}\n\nCheck the local server (Ollama/LM Studio) and the model name; make sure the model is downloaded.");
        put("settings.conn.unexpected", "Beklenmeyen Hata", "Unexpected Error");
        put("settings.conn.failed.title", "Bağlantı Testi - Başarısız", "Connection Test - Failed");
        put("settings.conn.failed.header", "Bağlantı Başarısız: {0}", "Connection Failed: {0}");
        put("settings.models.found", "{0} kullanılabilir model bulundu!", "Found {0} available models!");
        put("settings.models.refreshed.title", "Modeller Yenilendi", "Models Refreshed");
        put("settings.models.none.title", "Model Yok", "No Models");
        put("settings.models.none.api", "Model bulunamadı. API uç noktanızı kontrol edin.", "No models found. Check your API endpoint.");
        put("settings.models.error.api", "Modeller alınırken hata:\n{0}\n\nAPI uç noktanızın doğru olduğundan emin olun.", "Error fetching models:\n{0}\n\nMake sure your API endpoint is correct.");
        put("settings.models.none.local", "Model bulunamadı. Yerel sunucu {0} adresinde çalışıyor mu?", "No models found. Is the local server running at {0} ?");
        put("settings.models.error.local", "Modeller alınırken hata:\n{0}\n\nYerel sunucunun çalıştığından emin olun.", "Error fetching models:\n{0}\n\nMake sure the local server is running.");
        put("settings.reset.confirm", "Tüm ayarları varsayılanlara sıfırlamak istediğinizden emin misiniz?", "Are you sure you want to reset all settings to defaults?");
        put("settings.reset.confirm.title", "Ayarları Sıfırla", "Reset Settings");
        put("settings.cleardb.confirm", "⚠️ UYARI: Bu, TÜM tarama verilerini, bulguları ve geçmişi kalıcı olarak siler.\n\nTüm veritabanını temizlemek istediğinizden kesinlikle emin misiniz?", "⚠️ WARNING: This will permanently delete ALL scan data, findings, and history.\n\nAre you absolutely sure you want to clear the entire database?");
        put("settings.cleardb.confirm.title", "Veritabanını Temizle", "Clear Database");
        put("settings.cleardb.confirm2", "Bu işlem GERİ ALINAMAZ!\n\nTüm verileri kalıcı olarak silmek için EVET'e tıklayın.", "This action CANNOT be undone!\n\nClick YES to permanently delete all data.");
        put("settings.cleardb.confirm2.title", "Son Onay", "Final Confirmation");
        put("settings.cleardb.success", "✅ Veritabanı başarıyla temizlendi!\n\nTüm tarama verileri, bulgular ve geçmiş silindi.", "✅ Database cleared successfully!\n\nAll scan data, findings, and history have been deleted.");
        put("settings.cleardb.error", "❌ Veritabanı temizlenirken hata:\n{0}", "❌ Error clearing database:\n{0}");
        put("settings.probe.emptyresponse", "boş yanıt", "empty response");
        put("settings.probe.emptycontent", "boş içerik döndü", "returned empty content");
        put("settings.probe.err.unknown", "bilinmeyen hata", "unknown error");
        put("settings.probe.err.timeout", "zaman aşımı (60sn)", "timed out (60s)");
        put("settings.probe.err.server", "sunucu hatası (HTTP {0})", "server error (HTTP {0})");
        put("settings.probe.err.notfound", "model şu an mevcut değil (HTTP {0})", "model unavailable (HTTP {0})");
        put("settings.probe.err.conn", "sunucuya ulaşılamadı / bağlantı kesildi", "couldn't reach the server / connection dropped");
        // ---- FindingsPanel.java (99) ----
        put("findings.title", "Güvenlik Bulguları", "Vulnerability Findings");
        put("findings.count", "{0} bulgu", "{0} findings");
        put("findings.btn.proReport", "Pro Rapor (DOCX)", "Pro Report (DOCX)");
        put("findings.btn.proReport.tip", "Bulguları profesyonel Word raporu olarak dışa aktar (AI yönetici özeti + OWASP/CVSS/repro/kanıt)", "Export findings as a professional Word report (AI executive summary + OWASP/CVSS/repro/evidence)");
        put("findings.report.none", "Rapor için bulgu yok.", "No findings to report.");
        put("findings.report.generating", "Rapor üretiliyor (AI özet + bulgu anlatısı)… Tamamlanınca bildirilecek.", "Generating report (AI summary + finding narrative)… You will be notified when it's done.");
        put("findings.report.saved", "Pro rapor kaydedildi:", "Pro report saved:");
        put("findings.report.error", "Rapor hatası:", "Report error:");
        put("findings.col.type", "Tür", "Type");
        put("findings.col.severity", "Önem", "Severity");
        put("findings.col.cvss", "CVSS", "CVSS");
        put("findings.col.priority", "Öncelik", "Priority");
        put("findings.col.confidence", "Güven", "Confidence");
        put("findings.col.url", "URL", "URL");
        put("findings.btn.clearAll", "Hepsini Temizle", "Clear All");
        put("findings.btn.export", "Dışa Aktar", "Export");
        put("findings.btn.sarif", "SARIF", "SARIF");
        put("findings.btn.sarif.tip", "Bulguları SARIF 2.1.0 olarak kaydet (GitHub code scanning / DefectDojo; CVSS vektörü + OWASP API/WSTG etiketleri)", "Save findings as SARIF 2.1.0 (GitHub code scanning / DefectDojo; CVSS vector + OWASP API/WSTG tags)");
        put("findings.msg.sarifSaved", "SARIF dosyası kaydedildi:", "SARIF file saved:");
        put("findings.btn.falsePositive", "False Positive", "False Positive");
        put("findings.detail.selectPrompt", "Ayrıntıları görmek için bir bulgu seçin", "Select a finding to view details");
        put("findings.btn.sendToRepeater", "Repeater'a Gönder", "Send to Repeater");
        put("findings.btn.generatePoC", "PoC Üret", "Generate PoC");
        put("findings.btn.fullDetails", "Tüm Ayrıntılar", "Full Details");
        put("findings.tab.vulnInfo", "Zafiyet Bilgisi", "Vulnerability Info");
        put("findings.tab.request", "İstek", "Request");
        put("findings.tab.responseHighlighted", "Yanıt (Vurgulanmış)", "Response (Highlighted)");
        put("findings.noRequestData", "İstek verisi yok", "No request data available");
        put("findings.noResponseData", "Yanıt verisi yok", "No response data available");
        put("findings.responseTruncated", "... (Yanıt performans için kısaltıldı)", "... (Response truncated for performance)");
        put("findings.label.severityWord", "önem", "severity");
        put("findings.label.priority", "Öncelik", "Priority");
        put("findings.label.confidence", "Güven", "Confidence");
        put("findings.label.description", "Açıklama:", "Description:");
        put("findings.label.cwe", "CWE:", "CWE:");
        put("findings.label.owasp", "OWASP:", "OWASP:");
        put("findings.label.owaspApi", "OWASP API:", "OWASP API:");
        put("findings.label.wstg", "WSTG:", "WSTG:");
        put("findings.label.cvssVector", "CVSS Vektörü:", "CVSS Vector:");
        put("findings.label.evidence", "Kanıt:", "Evidence:");
        put("findings.label.remediation", "Çözüm:", "Remediation:");
        put("findings.label.references", "Referanslar:", "References:");
        put("findings.sev.critical", "Kritik", "Critical");
        put("findings.sev.high", "Yüksek", "High");
        put("findings.sev.medium", "Orta", "Medium");
        put("findings.sev.low", "Düşük", "Low");
        put("findings.sev.info", "Bilgi", "Info");
        put("findings.prio.high", "yüksek", "high");
        put("findings.prio.medium", "orta", "medium");
        put("findings.prio.low", "düşük", "low");
        put("findings.prio.veryLow", "çok düşük", "very low");
        put("findings.dialog.details.title", "Zafiyet Ayrıntıları", "Vulnerability Details");
        put("findings.tab.details", "Ayrıntılar", "Details");
        put("findings.tab.references", "Referanslar", "References");
        put("findings.btn.copyReport", "Raporu Kopyala", "Copy Report");
        put("findings.msg.reportCopied", "Rapor panoya kopyalandı!", "Report copied to clipboard!");
        put("findings.title.success", "Başarılı", "Success");
        put("findings.btn.close", "Kapat", "Close");
        put("findings.label.affectedUrl", "Etkilenen URL:", "Affected URL:");
        put("findings.label.confidenceColon", "Güven:", "Confidence:");
        put("findings.label.priorityColon", "Öncelik:", "Priority:");
        put("findings.heading.description", "Açıklama", "Description");
        put("findings.heading.evidence", "Kanıt", "Evidence");
        put("findings.heading.exploitation", "İstismar", "Exploitation");
        put("findings.heading.remediation", "Çözüm", "Remediation");
        put("findings.heading.affectedUrl", "Etkilenen URL", "Affected URL");
        put("findings.heading.classification", "Sınıflandırma", "Classification");
        put("findings.heading.references", "Referanslar", "References");
        put("findings.legend.evidence", "Kanıt", "Evidence");
        put("findings.legend.sensitive", "Hassas Veri", "Sensitive Data");
        put("findings.legend.error", "Hata/Uyarı", "Error/Warning");
        put("findings.heading.securityReferences", "Güvenlik Referansları", "Security References");
        put("findings.noReferences", "Belirli bir referans yok.", "No specific references available.");
        put("findings.heading.relatedResources", "İlgili Kaynaklar", "Related Resources");
        put("findings.msg.cannotDetermineHost", "Hedef host belirlenemiyor", "Cannot determine target host");
        put("findings.msg.sentToRepeater", "İstek Repeater'a gönderildi!", "Request sent to Repeater!");
        put("findings.title.error", "Hata", "Error");
        put("findings.msg.errorPrefix", "Hata:", "Error:");
        put("findings.msg.pocError", "PoC üretme hatası:", "Error generating PoC:");
        put("findings.menu.sendToRepeater", "📤 Repeater'a Gönder", "📤 Send to Repeater");
        // Reproduction bundle (replayable proof trail)
        put("findings.menu.repro", "🧾 Kanıt Paketi", "🧾 Reproduction Bundle");
        put("findings.menu.reproRepeater", "Tüm adımları Repeater'a gönder", "Send all steps to Repeater");
        put("findings.menu.reproCurl", "curl olarak kopyala", "Copy as curl");
        put("findings.menu.reproHar", "HAR olarak kopyala", "Copy as HAR");
        put("findings.msg.noRepro", "Bu bulgunun kanıt paketi yok.", "This finding has no reproduction bundle.");
        put("findings.msg.reproSent", "Kanıt paketi Repeater'a gönderildi ({0} adım).", "Reproduction bundle sent to Repeater ({0} steps).");
        put("findings.msg.reproCopied", "Kanıt paketi panoya kopyalandı.", "Reproduction bundle copied to clipboard.");
        put("repro.role.own", "Sahip isteği (kendi nesnesi)", "Owner request (own object)");
        put("repro.role.attack", "Saldırı (kurbanın id'si)", "Attack (victim's id)");
        put("repro.role.control", "Negatif kontrol (geçersiz id)", "Negative control (invalid id)");
        put("repro.role.public", "Public sonda (yetki kaldırılmış)", "Public probe (auth stripped)");
        put("repro.role.victim", "Kurban oturumu (ground-truth)", "Victim session (ground truth)");
        put("repro.detail.authStripped", "yetki başlıkları kaldırıldı", "auth headers stripped");
        put("repro.curl.header", "AppSecHunter kanıt paketi — adımları sırayla çalıştırın", "AppSecHunter reproduction bundle — run the steps in order");
        put("repro.text.header", "AppSecHunter Kanıt Paketi", "AppSecHunter Reproduction Bundle");
        put("repro.text.request", "İSTEK", "REQUEST");
        put("repro.text.response", "YANIT", "RESPONSE");
        // Reproducibility re-check (burp.scan.ReplayVerifier)
        put("replay.reproduced", "Tekrar-üretim kontrolü: kendi nesne, saldırı ve kontrol istekleri yeniden gönderildi; sonuç aynı (kararlı).", "Reproducibility check: the own-object, attack and control requests were sent again; the result is the same (stable).");
        put("replay.needsReview", "⚠ Tekrar-üretim kontrolü sonucu yeniden üretemedi — MANUEL İNCELEME gerekli (bir kez görüldü, tekrar gönderimde doğrulanamadı).", "⚠ The reproducibility check could NOT reproduce the result — NEEDS HUMAN REVIEW (seen once, not confirmed on re-send).");
        put("replay.unavailable", "Tekrar-üretim kontrolü yapılamadı (host bloklu / kanıt paketi eksik) — ilk sonuç korundu.", "Reproducibility check not run (host blocked / incomplete evidence bundle) — first result kept.");
        put("replay.notReproduced.status", "Tekrar gönderimde saldırı isteği HTTP {0} döndü (200 nesne değil).", "On re-send the attack request returned HTTP {0} (not a 200 object).");
        put("replay.notReproduced.det", "Tekrar gönderimde yabancı sahip belirteci bulunamadı.", "No foreign owner tokens on re-send.");
        put("findings.badge.needsReview", "İNCELE", "NEEDS REVIEW");
        put("findings.needsReview.banner", "Bu bir doğrulanmış bulgu değil, doğrulanması gereken bir ipucudur. Neden kesinleştirilemediği aşağıdaki notlarda yazıyor.", "This is a lead to verify, not a confirmed finding. The notes below say why it could not be settled.");
        put("findings.menu.generatePoC", "💻 PoC Üret", "💻 Generate PoC");
        put("findings.menu.viewDetails", "Ayrıntıları Gör", "View Details");
        put("findings.menu.markFalsePositive", "❌ False Positive Olarak İşaretle", "❌ Mark as False Positive");
        put("findings.msg.noFindingSelected", "Bulgu seçilmedi.", "No finding selected.");
        put("findings.title.cannotGeneratePoC", "PoC Üretilemiyor", "Cannot Generate PoC");
        put("findings.dialog.generatingPoC.title", "PoC Üretiliyor", "Generating PoC");
        put("findings.msg.generatingPoC", "⏳ Kavram Kanıtı (PoC) üretiliyor...", "⏳ Generating Proof of Concept...");
        put("findings.msg.pocFailed", "PoC üretilemedi:", "Failed to generate PoC:");
        put("findings.dialog.poc.title", "PoC —", "PoC for");
        // Reproduction note (burp.PoCGenerator) — evidence only, no payloads
        put("poc.noFinding", "Bulgu seçilmedi.", "No finding selected.");
        put("poc.heading", "Yeniden üretim notu", "Reproduction note");
        put("poc.ai.heading", "Özet (AI tarafından yazıldı — aşağıdaki kayıtlarla karşılaştırın)", "Walkthrough (written by the AI — check it against the records below)");
        put("poc.severity", "Önem", "Severity");
        put("poc.confidence", "Güven", "Confidence");
        put("poc.needsReview", "⚠ Bu doğrulanmış bir bulgu değil, doğrulanması gereken bir ipucudur.", "⚠ This is a lead to verify, not a confirmed finding.");
        put("poc.what", "Ne gözlendi", "What was observed");
        put("poc.transactions", "Kaydedilen istekler", "Recorded requests");
        put("poc.transactions.bundle", "Tarama sırasında gönderilen kanıt istekleri, sırasıyla. Kimlik bilgileri <redacted> ile değiştirildi; canlı oturumla tekrar oynatmak için bulgunun 'Kanıt Paketi' menüsünü kullanın.", "The evidence requests sent during the scan, in order. Credentials are replaced with <redacted>; to replay with a live session use the finding's 'Reproduction Bundle' menu.");
        put("poc.transactions.single", "Bulguyla ilişkili istek (kimlik bilgileri <redacted> ile değiştirildi):", "The request associated with the finding (credentials replaced with <redacted>):");
        put("poc.transactions.none", "Bu bulgu için kaydedilmiş bir istek yok.", "No request was recorded for this finding.");
        put("poc.answered", "Yanıt", "Answered");
        put("poc.verify", "Nasıl doğrulanır", "How to verify");
        put("poc.verify.access", "'Saldırı' isteğini, nesnenin sahibi OLMAYAN bir hesabın oturumuyla gönderin. Doğru korunan bir sistem 403 ya da 404 döner ve başka hesaba ait hiçbir veri içermez. Yanıtı negatif kontrolle (geçersiz id) ve hesabın kendi nesnesiyle karşılaştırın: sızıntı varsa yanıtta başka sahibin kimlik verisi (e-posta, hesap/müşteri no vb.) görünür. Düzeltmeden sonra aynı isteği yeniden gönderip 403/404 aldığınızı doğrulayın.", "Send the 'attack' request with the session of an account that does NOT own the object. A correctly protected system answers 403 or 404 and returns none of another account's data. Compare the answer with the negative control (invalid id) and with the account's own object: if there is a leak, another owner's identity data (e-mail, account / customer number …) is in the response. After the fix, send the same request again and confirm it gets 403/404.");
        put("poc.verify.generic", "Yukarıdaki isteği yeniden gönderin ve yanıtı aşağıdaki kanıtla karşılaştırın. Düzeltmeden sonra aynı isteğin artık bu yanıtı üretmediğini doğrulayın.", "Send the request above again and compare the answer with the evidence below. After the fix, confirm the same request no longer produces it.");
        put("poc.evidence", "Kanıt", "Evidence");
        put("poc.remediation", "Düzeltme", "Remediation");
        put("poc.truncated", "kısaltıldı", "truncated");
        put("poc.footer", "Bu not yalnızca tarama sırasında gözlenenlerden üretildi; saldırı yükü ya da istismar kodu içermez.", "This note was produced only from what the scan observed; it contains no attack payload or exploit code.");
        put("findings.poc.heading", "💻 Kavram Kanıtı (PoC)", "💻 Proof of Concept");
        put("findings.msg.repeaterFailed", "Repeater'a gönderilemedi:", "Failed to send to Repeater:");
        put("findings.btn.sendToIntruder", "Intruder'a Gönder", "Send to Intruder");
        put("findings.msg.sentToIntruder", "İstek Intruder'a gönderildi!", "Request sent to Intruder!");
        put("findings.msg.intruderFailed", "Intruder'a gönderilemedi:", "Failed to send to Intruder:");
        put("findings.btn.copyToClipboard", "📋 Panoya Kopyala", "📋 Copy to Clipboard");
        put("findings.msg.pocCopied", "PoC panoya kopyalandı!", "PoC copied to clipboard!");
        put("findings.title.cannotSendToRepeater", "Repeater'a Gönderilemiyor", "Cannot Send to Repeater");
        put("findings.msg.noRequestForFinding", "Bu bulgu için istek verisi yok.\nBu durum, bulgu istek verisi olmadan veritabanından yüklendiğinde oluşabilir.", "No request data available for this finding.\nThis can happen if the finding was loaded from database without request data.");
        put("findings.msg.cannotDetermineHostPort", "Bu bulgu için hedef host/port belirlenemiyor.", "Cannot determine target host/port for this finding.");
        put("findings.msg.sentToRepeaterSuccess", "İstek Repeater'a başarıyla gönderildi!", "Request sent to Repeater successfully!");
        put("findings.msg.selectFirst", "Lütfen önce bir bulgu seçin.", "Please select a finding first.");
        put("findings.msg.confirmFalsePositive", "'{0}' false positive olarak işaretlensin mi?", "Mark '{0}' as false positive?");
        put("findings.title.confirmFalsePositive", "False Positive Onayı", "Confirm False Positive");
        put("findings.msg.falsePositiveReason", "Neden false positive? (opsiyonel — öğrenme döngüsünü besler)", "Why is this a false positive? (optional — feeds the learning loop)");
        put("findings.title.falsePositiveNote", "False Positive Notu", "False Positive Note");
        put("findings.msg.markedFalsePositive", "False positive olarak işaretlendi.", "Marked as false positive.");
        put("findings.msg.noFindingsToExport", "Dışa aktarılacak bulgu yok.", "No findings to export.");
        put("findings.msg.exportedToClipboard", "Bulgular panoya aktarıldı!", "Findings exported to clipboard!");
        // ---- AssistantPanel.java (43) ----
        put("copilot.header.title", "🛰️ Security Copilot", "🛰️ Security Copilot");
        put("copilot.header.subtitle", "Trafiği pasif izler · test edilecek uçları önerir · otonom avlar", "Passively watches traffic · suggests endpoints to test · hunts autonomously");
        put("copilot.welcome", "Trafiğinizi izliyorum. İlginç uçlar yukarıdaki Fırsatlar listesinde belirir — sağ tık ile test edebilir, ya da bir satır seçip bana o uçta ne deneyeceğinizi sorabilirsiniz. (Ambient'i Settings → Ambient Security Copilot'tan açın.)", "I'm watching your traffic. Interesting endpoints appear in the Opportunities list above — right-click to test them, or select a row and ask me what to try on that endpoint. (Enable Ambient from Settings → Ambient Security Copilot.)");
        put("copilot.opp.title", "Fırsatlar (pasif triyaj)", "Opportunities (passive triage)");
        put("copilot.opp.status", "{0} uç · {1} kuyrukta", "{0} endpoints · {1} queued");
        put("copilot.col.score", "Skor", "Score");
        put("copilot.col.host", "Host", "Host");
        put("copilot.col.method", "Metot", "Method");
        put("copilot.col.path", "Yol", "Path");
        put("copilot.col.class", "Sınıf", "Class");
        put("copilot.col.status", "Durum", "Status");
        put("copilot.oppStatus.queued", "kuyrukta", "queued");
        put("copilot.oppStatus.running", "çalışıyor", "running");
        put("copilot.oppStatus.done", "bitti", "done");
        put("copilot.oppStatus.skipped", "atlandı (test edilmedi)", "skipped (not tested)");
        put("copilot.oppStatus.ignored", "yoksayıldı", "ignored");
        put("copilot.oppStatus.new", "yeni", "new");
        put("copilot.hunt.pause", "⏸ Avlamayı Durdur", "⏸ Pause Hunting");
        put("copilot.hunt.resume", "▶ Avlamayı Sürdür", "▶ Resume Hunting");
        put("copilot.hunt.terminate", "⛔ Sonlandır", "⛔ Terminate");
        put("copilot.hunt.toggle.tip", "Otonom avlamayı duraklat / sürdür — aynı buton açıp kapatır", "Pause / resume autonomous hunting — the same button toggles it");
        put("copilot.hunt.terminate.tip", "Avcıyı tamamen sonlandır ve ambient avlama ayarını kapat", "Terminate the hunter completely and turn off the ambient hunting setting");
        put("copilot.meter.hunterOff", "Avcı kapalı", "Hunter off");
        put("copilot.meter.pausedPrefix", "⏸ Duraklatıldı · ", "⏸ Paused · ");
        put("copilot.meter.token", "Token", "Token");
        put("copilot.meter.time", "Süre", "Time");
        put("copilot.meter.active", "Aktif", "Active");
        put("copilot.meter.queue", "Kuyruk", "Queue");
        put("copilot.meter.minutesSuffix", "dk", "min");
        put("copilot.menu.test", "🎯 Test et (playbook agentic)", "🎯 Test (agentic playbook)");
        put("copilot.menu.fastScan", "⚡ Hızlı tara (deterministik)", "⚡ Fast scan (deterministic)");
        put("copilot.menu.ignore", "✖ Yoksay", "✖ Ignore");
        put("copilot.input.tip", "Seçili uç hakkında soru sorun, Enter'a basın", "Ask a question about the selected endpoint, press Enter");
        put("copilot.btn.send", "Gönder ➤", "Send ➤");
        put("copilot.btn.clear", "Temizle", "Clear");
        put("copilot.chatCleared", "Sohbet temizlendi.", "Chat cleared.");
        put("copilot.role.copilot", "Copilot", "Copilot");
        put("copilot.role.you", "Siz", "You");
        put("copilot.error.noReply", "Yanıt alınamadı: {0}\nSettings → Test Connection ile bağlantıyı kontrol edin.", "Could not get a reply: {0}\nCheck the connection via Settings → Test Connection.");
        put("copilot.status.typing", "Copilot yazıyor…", "Copilot is typing…");
        put("copilot.status.huntTerminated", "Otonom avlama sonlandırıldı (Settings'ten yeniden açabilirsiniz).", "Autonomous hunting terminated (you can re-enable it from Settings).");
        put("copilot.status.huntResumed", "Avlama sürdürüldü.", "Hunting resumed.");
        put("copilot.status.huntPaused", "Avlama duraklatıldı — aynı butonla ('Avlamayı Sürdür') devam edin.", "Hunting paused — continue with the same button ('Resume Hunting').");
        put("copilot.status.runningInDetection", "Detection sekmesinde çalışıyor: {0}", "Running in the Detection tab: {0}");
        put("copilot.status.cancelled", "İptal edildi (agresif test onayı verilmedi).", "Cancelled (intrusive-test confirmation was declined).");
        put("copilot.status.heuristicOff", "Deterministik modül katmanı kapalı (varsayılan: yalnız AI). Bu uç için 'Test et' ile AI avını çalıştırın ya da katmanı Ayarlar'dan açın.", "The deterministic module layer is off (default: AI-only). Run the AI hunt with 'Test' for this endpoint, or enable the layer in Settings.");
        // ---- AssistantPanel.java — IDOR enrichment ----
        put("copilot.idor.role", "Copilot · IDOR", "Copilot · IDOR");
        put("copilot.btn.explainIdor", "🤖 IDOR'u açıkla", "🤖 Explain IDOR");
        put("copilot.btn.explainIdor.tip", "Son doğrulanan (ya da seçili olası) IDOR'u AI ile derinlemesine açıkla", "Use AI to deeply explain the last confirmed (or selected suspected) IDOR");
        put("copilot.idor.confirmed.title", "🚨 IDOR DOĞRULANDI", "🚨 IDOR CONFIRMED");
        put("copilot.idor.confirmed.alert", "IDOR doğrulandı: {0}", "IDOR confirmed: {0}");
        put("copilot.idor.confirmed.status", "🚨 IDOR doğrulandı: {0}", "🚨 IDOR confirmed: {0}");
        put("copilot.idor.candidate.title", "🔍 Olası IDOR", "🔍 Possible IDOR");
        put("copilot.idor.candidate.more", "… ve {0} olası IDOR ucu daha (yukarıdaki Fırsatlar tablosuna bakın).", "… and {0} more possible IDOR endpoints (see the Opportunities table above).");
        put("copilot.idor.none", "Henüz açıklanacak bir IDOR yok. Bir IDOR doğrulanınca ya da tabloda olası bir IDOR seçince bu düğme çalışır.", "No IDOR to explain yet. This works once an IDOR is confirmed, or you select a possible IDOR in the table.");
        put("copilot.idor.field.type", "Tür", "Type");
        put("copilot.idor.field.location", "Konum", "Location");
        put("copilot.idor.field.confidence", "Güven", "Confidence");
        put("copilot.idor.field.evidence", "Kanıt", "Evidence");
        put("copilot.idor.field.host", "Host", "Host");
        put("copilot.idor.field.score", "Skor", "Score");
        put("copilot.idor.field.reason", "Neden", "Reason");
        put("copilot.idor.confirmed.verify", "Nasıl doğrularsın: aynı isteği BAŞKA bir kullanıcının kimliğiyle (veya oturumsuz) tekrarla; yanıt hâlâ yabancı nesneyi döndürüyorsa IDOR gerçektir.", "How to verify: replay the same request as ANOTHER user (or with no session); if the response still returns the foreign object, the IDOR is real.");
        put("copilot.idor.confirmed.cta", "→ Derin analiz için aşağıdaki '🤖 IDOR'u açıkla' düğmesine basın.", "→ Press '🤖 Explain IDOR' below for a deep analysis.");
        put("copilot.idor.candidate.cta", "→ Doğrulamak için tabloda sağ tık → 'Test et' (AI 3-oy konsensüsü karara bağlar).", "→ To confirm: right-click the row → 'Test' (decided by AI 3-vote consensus).");
        put("copilot.idor.explain.you", "IDOR'u açıkla: {0}", "Explain the IDOR: {0}");
        put("copilot.idor.explain.candidateYou", "Olası IDOR'u değerlendir: {0}", "Assess the possible IDOR: {0}");
        put("copilot.idor.reported", "✅ Bu IDOR aktif olarak doğrulandı ve Bulgular ekranına eklendi: {0} (sahiplik kontrolleri: anonim genel prob + negatif kontrol + yabancı-sahip belirteç + AI onayı).", "✅ This IDOR was actively verified and added to the Findings panel: {0} (ownership checks: anonymous public probe + negative control + foreign-owner token + AI confirmation).");
        put("copilot.idor.unconfirmed", "ℹ️ Aktif doğrulama bunu IDOR olarak kanıtlamadı (genel/paylaşılan kaynak, kendi veriniz ya da yeterli kanıt yok) — bulgu olarak EKLENMEDİ: {0}.", "ℹ️ Active verification did not prove this as IDOR (public/shared resource, your own data, or insufficient evidence) — NOT filed as a finding: {0}.");
        put("copilot.idor.reported.desc", "AI derin analizi bu uçta yabancı nesneye erişim (IDOR/BOLA) olduğu sonucuna vardı. Aktif olarak yeniden test edilmedi — ikinci bir kimlikle doğrulanmalı.", "AI deep-dive concluded this endpoint allows cross-object access (IDOR/BOLA). Not actively re-tested — confirm with a second identity.");
        put("copilot.btn.scenario", "🎯 Tüm Uygulamada IDOR/BOLA", "🎯 Whole-App IDOR/BOLA");
        put("copilot.btn.scenario.tip", "Seçili (ya da en üstteki) uca ait host'ta uçtan uca IDOR/BAC/BOLA senaryosu çalıştır: çapraz-sahip BOLA + uç-başına URL & gövde id takası", "Run an end-to-end IDOR/BAC/BOLA scenario on the selected (or top) endpoint's host: cross-owner BOLA + per-endpoint URL & body id swapping");
        put("copilot.idor.scenario.noTarget", "Önce hedef trafiği üret: uygulamada gez (mümkünse 2 farklı kullanıcıyla giriş yap), Fırsatlar listesi dolunca bir uç seç ve tekrar dene.", "Generate target traffic first: browse the app (ideally log in as 2 different users), then once the Opportunities list fills, select an endpoint and try again.");
        put("copilot.idor.scenario.crossTab", "Çapraz-sahip BOLA — {0}", "Cross-owner BOLA — {0}");
        put("copilot.idor.scenario.perEndpointTab", "Uç-başına IDOR/BAC — {0}", "Per-endpoint IDOR/BAC — {0}");
        put("copilot.idor.scenario.status", "IDOR/BOLA senaryosu çalışıyor: {0}", "IDOR/BOLA scenario running: {0}");
        put("copilot.idor.scenario.intro",
                "🎯 Tüm uygulamada IDOR/BAC/BOLA senaryosu başlatıldı ({0}). Detection sekmesinde iki aşama açıldı:\n"
                + "1) Çapraz-sahip BOLA — history'deki GERÇEK kimliklerle bir kullanıcının nesnesini DİĞER kullanıcı olarak çağırır, AI 3-oy konsensüsüyle doğrular (en az 2 oturum-açmış kimlik gerekir; yoksa bu aşama atlanır).\n"
                + "2) Uç-başına IDOR/BAC — her uçta URL VE request-body id'lerini (örn. customerId) takas eder + negatif kontrol + yetki (auth düşürme) testleri yapar; tek kimlikle de çalışır.\n"
                + "Bulgular burada 🚨 (doğrulandı) / 🔍 (olası) olarak duyurulacak. İpucu: tam BOLA için 2 farklı kullanıcıyla gezip trafiği biriktir; rol×uç matrisi için 'Yetki Matrisi' sekmesini kullan.",
                "🎯 Whole-app IDOR/BAC/BOLA scenario started ({0}). Two phases opened in the Detection tab:\n"
                + "1) Cross-owner BOLA — replays one user's object AS another using REAL identities from history, confirmed by AI 3-vote consensus (needs >=2 logged-in identities; otherwise this phase is skipped).\n"
                + "2) Per-endpoint IDOR/BAC — swaps URL AND request-body ids (e.g. customerId) + negative control + access-control (auth-drop) checks; works with a single identity too.\n"
                + "Findings are announced here as 🚨 (confirmed) / 🔍 (suspected). Tip: browse as 2 different users for full BOLA; use the 'Authorization Matrix' tab for the role×endpoint matrix.");
        // ---- AuthMatrixPanel.java (20) ----
        put("authz.summary.empty", "Henüz yetki matrisi çalıştırılmadı.", "Authorization matrix has not been run yet.");
        put("authz.summary.stats", "{0} endpoint × {1} rol  ·  {2} ihlal ({3} yüksek)", "{0} endpoints × {1} roles  ·  {2} violations ({3} high)");
        put("authz.col.severity", "Önem", "Severity");
        put("authz.col.type", "Tür", "Type");
        put("authz.col.endpoint", "Endpoint", "Endpoint");
        put("authz.col.evidence", "Kanıt", "Evidence");
        put("authz.col.role", "Rol", "Role");
        put("authz.col.token", "Token", "Token");
        put("authz.col.created", "Oluşturma", "Created");
        put("authz.col.method", "Method", "Method");
        put("authz.col.path", "Path", "Path");
        put("authz.btn.exportCsv", "CSV Dışa Aktar", "Export CSV");
        put("authz.btn.exportHtml", "HTML Dışa Aktar", "Export HTML");
        put("authz.btn.clear", "Temizle", "Clear");
        put("authz.btn.refresh", "Yenile", "Refresh");
        put("authz.btn.deleteRole", "Seçili Rolü Sil", "Delete Selected Role");
        put("authz.btn.loginProfiles", "🔐 Login Profilleri", "🔐 Login Profiles");
        put("authz.btn.loginProfiles.tip",
                "Login profillerini yönet (taze oturum) + AI Pentester ayarları — eskiden Ayarlar'daydı.",
                "Manage login profiles (fresh sessions) + AI Pentester settings — previously in Settings.");
        put("authz.identities.label", "Kimlikler (roller) — gerçek BOLA için ≥2 önerilir:", "Identities (roles) — ≥2 recommended for real BOLA:");
        put("authz.dialog.runFirst", "Önce bir matris çalıştırın.", "Run a matrix first.");
        put("authz.dialog.saved", "Kaydedildi: {0}", "Saved: {0}");
        put("authz.dialog.exportError", "Dışa aktarma hatası: {0}", "Export error: {0}");
        put("authz.dialog.autoRole", "Bu kimlik history'den otomatik bulundu (kayıtlı oturum değil), silinemez.",
                "This identity was auto-discovered from history (not a stored session) and cannot be deleted.");
        // ---- DetectionRunView.java (34) ----
        put("run.btn.abort", "Durdur ✕", "Abort ✕");
        put("run.notRunYet", "Henüz çalıştırılmadı", "Not run yet");
        put("run.stage.recon", "Keşif", "Recon");
        put("run.stage.hypothesis", "Hipotez", "Hypothesis");
        put("run.stage.testPlan", "Test Planı", "Test Plan");
        put("run.stage.execute", "Yürüt", "Execute");
        put("run.stage.analyze", "Analiz", "Analyze");
        put("run.stage.verify", "Doğrula", "Verify");
        put("run.stage.report", "Rapor", "Report");
        put("run.col.num", "#", "#");
        put("run.col.test", "Test", "Test");
        put("run.col.location", "Konum", "Location");
        put("run.col.target", "Hedef", "Target");
        put("run.col.payload", "Payload", "Payload");
        put("run.col.result", "Sonuç", "Result");
        put("run.activeTests", "Aktif Testler", "Active Tests");
        put("run.tab.log", "Log", "Log");
        put("run.tab.request", "İstek", "Request");
        put("run.tab.response", "Yanıt", "Response");
        put("run.target", "Hedef: {0}", "Target: {0}");
        put("run.mode.auto", "Mod: Otomatik", "Mode: Automatic");
        put("run.preview.notReady", "(istek/yanıt henüz hazır değil)", "(request/response not ready yet)");
        put("run.preview.noRequest", "(istek yok)", "(no request)");
        put("run.preview.noResponse", "(yanıt yok)", "(no response)");
        put("run.status.running", "⏳ çalışıyor", "⏳ running");
        put("run.counter", "Gönderilen: {0} · Hata: {1}", "Sent: {0} · Errors: {1}");
        put("run.siteScan", "🌐 Site Taraması: {0}", "🌐 Site Scan: {0}");
        // Scan task (burp.task): one target, the steps one after another
        put("task.step.prepare", "Hazırlık", "Preparation");
        put("task.step.surface", "Yüzey", "Surface");
        put("task.step.matrix", "Yetki matrisi", "Authorization matrix");
        put("task.step.access", "Çapraz-hesap erişimi", "Cross-account access");
        put("task.step.heuristic", "Sezgisel tarama", "Heuristic scan");
        put("task.step.agent", "Ajan incelemesi", "Agent review");
        put("task.skip.noAi", "Atlandı: AI modeli yapılandırılmamış", "Skipped: no AI model configured");
        put("task.skip.heuristicOff", "Atlandı: sezgisel katman kapalı", "Skipped: the heuristic layer is off");
        put("task.step.failed", "Adım hata verdi; ayrıntı Burp'ün Errors sekmesinde. Sonraki adıma geçildi.", "The step failed; details are in Burp's Errors tab. Moved on to the next step.");
        put("task.step.stopped", "Durduruldu", "Stopped");
        put("task.sum.prepare", "{0} kimlik hazır", "{0} identities ready");
        put("task.sum.prepare.none", "Kimlik bulunamadı; yalnız oturumsuz testler yapılır", "No identity found; only anonymous tests will run");
        put("task.sum.surface", "{0} uç nokta", "{0} endpoints");
        put("task.sum.matrix", "{0} uç nokta × {1} kimlik", "{0} endpoints × {1} identities");
        put("task.sum.findings", "{0} doğrulandı · {1} incele", "{0} confirmed · {1} to review");
        put("task.sum.none", "bulgu yok", "no findings");
        put("task.heuristic.seedSkipped", "Başlangıç isteği ({0}) salt-okunur modda yeniden gönderilmedi.", "The starting request ({0}) was not re-sent in read-only mode.");
        put("task.agent.noModel", "Sahiplik modeli yok; ajan yalnız uç nokta bazında çalışıyor.", "No ownership model; the agent works endpoint by endpoint only.");
        put("task.agent.aiDown", "AI modeline ulaşılamadı; ajan incelemesi yapılamadı. Ayarlar'dan bağlantıyı sınayın.", "The AI model could not be reached; the agent review did not run. Test the connection in Settings.");
        put("task.agent.aiPartial", "{0} / {1} ajan koşusunda AI yanıt vermedi", "the AI did not answer in {0} of {1} agent runs");
        put("task.agent.noSiteHunt", "Sezgisel katman açık: uç nokta bazlı ajan avı çalıştırılmadı.", "The heuristic layer is on: the endpoint-by-endpoint agent hunt was not run.");

        // ---- task screen (TaskPanel)
        put("tab.task", "Görev", "Task");
        put("tab.fullscan", "Tam tarama", "Full scan");
        put("menu.chat", "Göreve ekle", "Add to task");
        put("menu.chat.tip", "İsteği görev sohbetine ekler. Bir şey göndermez; ne yapılacağını sen yazarsın.", "Adds the request to the task conversation. Sends nothing; you write what to do with it.");
        put("chat.ai.missing", "AI modeli ayarlı değil.", "No AI model is set up.");
        put("tab.advanced", "Gelişmiş", "Advanced");
        put("tab.runs", "Diğer taramalar", "Other scans");
        put("task.skip.noAi.plan", "çalışmayacak: AI modeli yapılandırılmamış", "will not run: no AI model configured");
        put("task.skip.heuristicOff.plan", "çalışmayacak: sezgisel katman kapalı", "will not run: the heuristic layer is off");
        put("task.ui.new.title", "Yeni görev", "New task");
        put("task.ui.new.sub", "Hedefi seç ya da yaz, sonra başlat. Adımlar sırayla, kendiliğinden ilerler.", "Pick or type the target, then start. The steps run one after another on their own.");
        put("task.ui.target", "Hedef", "Target");
        put("task.ui.target.refresh", "Yenile", "Refresh");
        put("task.ui.target.refresh.tip", "Hedef listesini Proxy geçmişinden yeniden oku", "Re-read the target list from the Proxy history");
        put("task.ui.target.loading", "Proxy geçmişi okunuyor…", "Reading the Proxy history…");
        put("task.ui.target.empty", "Proxy geçmişinde hedef yok. Adresi yaz ya da Burp'ün tarayıcısıyla hedefte gezip Yenile'ye bas.", "No target in the Proxy history. Type the address, or browse the target with Burp's browser and press Refresh.");
        put("task.ui.manual.placeholder", "Listeden seç ya da adres yaz: ornek.com", "Pick from the list or type an address: example.com");
        put("task.ui.manual.tip", "Listeden seç ya da adres yaz: ornek.com, ornek.com:8443. http:// yazmazsan https kullanılır.", "Pick from the list or type an address: example.com, example.com:8443. https is used unless you type http://.");
        put("task.ui.manual.invalid", "Bu bir adres değil. Örnek: ornek.com, ornek.com:8443 ya da https://ornek.com/uygulama", "This is not an address. Examples: example.com, example.com:8443 or https://example.com/app");
        put("task.ui.manual.scheme", "Yalnız http ve https adresleri taranabilir.", "Only http and https addresses can be scanned.");
        put("task.ui.manual.userinfo", "Adreste kullanıcı adı ya da parola olamaz. Hesabı aşağıdaki Kimlikleri yönet bağlantısından ekle.", "The address cannot hold a user name or password. Add the account with the Manage identities link below.");
        put("task.ui.manual.outOfScope", "Bu adres Burp kapsamında değil; başlatırken kapsama eklemek için sorulur.", "This address is not in Burp's scope; on start you will be asked to add it.");
        put("task.ui.target.outOfScope", "Bu host Burp kapsamında değil; başlatırken ayrıca sorulur.", "This host is not in Burp's scope; you will be asked again on start.");
        put("task.ui.mode", "Kip", "Mode");
        put("task.ui.mode.readonly", "Salt-okunur", "Read-only");
        put("task.ui.mode.readonly.desc", "Yalnız GET, HEAD ve OPTIONS gönderilir; hedefte bir şey değişmez.", "Only GET, HEAD and OPTIONS are sent; nothing changes on the target.");
        put("task.ui.mode.testenv", "Test ortamı", "Test environment");
        put("task.ui.mode.testenv.desc", "POST, PUT ve PATCH de gönderilir; hedefte veri değişebilir.", "POST, PUT and PATCH are sent too; data on the target may change.");
        put("task.ui.plan", "Plan", "Plan");
        put("task.ui.facts.identities", "{0} login profili · {1} kayıtlı oturum", "{0} login profiles · {1} saved sessions");
        put("task.ui.facts.noIdentity", "Kayıtlı hesap yok; oturumlar Proxy geçmişinden toplanır.", "No saved accounts; sessions are collected from Proxy history.");
        put("task.ui.facts.oneIdentity", "1 kayıtlı hesap; diğer oturumlar Proxy geçmişinden toplanır.", "1 saved account; other sessions are collected from Proxy history.");
        put("task.ui.facts.aiMissing", "AI hazır değil ({0} eksik): bulgular için model yine denenir, doğrulanamayanlar \"İncele\"ye düşer.", "AI not ready ({0} missing): the model is still tried for findings; unverified ones go to \"To review\".");
        put("task.ui.ai.piece.key", "anahtar", "key");
        put("task.ui.ai.piece.model", "model", "model");
        put("task.ui.ai.piece.url", "URL", "URL");
        put("task.ui.ai.untested", "Bağlantı henüz sınanmadı; görev başlarken bir kez sınanır.", "Connection not tested yet; it is checked once when the task starts.");
        put("task.ui.ai.checking", "AI bağlantısı sınanıyor…", "Checking AI connection…");
        put("task.ui.ai.reachable", "AI modeline ulaşılıyor ({0} ms)", "AI model reachable ({0} ms)");
        put("task.ui.ai.unreachable", "AI modeline ulaşılamıyor ({0}): ajan adımı çalışmaz, diğer adımlar çalışır.", "AI model unreachable ({0}): the agent step will not run, the other steps will.");
        put("task.ui.ai.cat.no_connection", "bağlantı yok", "no connection");
        put("task.ui.ai.cat.unauthorized", "yetkisiz", "unauthorized");
        put("task.ui.ai.cat.model_not_found", "model bulunamadı", "model not found");
        put("task.ui.ai.cat.timeout", "zaman aşımı", "timeout");
        put("task.ui.ai.cat.rate_limited", "istek sınırı aşıldı", "rate-limited");
        put("task.ui.ai.cat.other", "başka bir hata", "other error");
        put("task.ui.link.testAi", "Bağlantıyı sına", "Test connection");
        put("task.skip.aiUnreachable", "Atlandı: AI modeline ulaşılamıyor", "Skipped: AI model unreachable");
        put("task.skip.aiUnreachable.plan", "çalışmayacak: AI modeline ulaşılamıyor", "will not run: AI model unreachable");
        put("task.ui.facts.ai", "AI: {0}", "AI: {0}");
        put("task.ui.facts.noAi", "AI yapılandırılmamış: ajan adımı çalışmaz, diğer adımlar çalışır.", "No AI configured: the agent step will not run, the other steps will.");
        put("task.ui.link.identities", "Kimlikleri yönet", "Manage identities");
        put("task.ui.link.settings", "AI ayarları", "AI settings");
        put("task.ui.start", "Başlat", "Start");
        put("task.ui.stop", "Durdur", "Stop");
        put("task.ui.stopping", "Durduruluyor…", "Stopping…");
        put("task.ui.newTask", "Yeni görev", "New task");
        put("task.ui.busy", "Bir görev zaten çalışıyor. Önce onu durdur ya da bitmesini bekle.", "A task is already running. Stop it or wait for it to finish first.");
        put("task.ui.state.starting", "Başlıyor…", "Starting…");
        put("task.ui.state.step", "Adım {0} / {1} · {2}", "Step {0} / {1} · {2}");
        put("task.ui.state.between", "Adım {0} / {1}", "Step {0} / {1}");
        put("task.ui.state.done", "Tamamlandı", "Finished");
        put("task.ui.state.stopped", "Durduruldu", "Stopped");
        put("task.ui.state.failed", "{0} adım hata verdi", "failed steps: {0}");
        put("task.ui.dur.s", "{0} sn", "{0} s");
        put("task.ui.dur.ms", "{0} dk {1} sn", "{0} min {1} s");
        put("task.ui.state.skipped", "{0} adım atlandı", "{0} steps skipped");
        put("task.ui.state.notRun", "{0} adım çalışmadı", "{0} steps did not run");
        put("task.ui.row.pending", "Sırada", "Queued");
        put("task.ui.row.running", "Çalışıyor…", "Running…");
        put("task.ui.row.notRun", "Çalışmadı", "Did not run");
        put("task.ui.now", "Şu an ne yapılıyor", "What is happening now");
        put("task.ui.result", "Sonuç", "Result");
        put("task.progress.judging", "AI aday ihlali değerlendiriyor: {0} / {1}", "AI is assessing candidate violation {0} / {1}");
        put("f.sm.matrix.noUnauthResp", "Yetkisiz kimliğin aldığı yanıt elde yok (boş ya da kaydedilmemiş). Değerlendirilecek kanıt olmadığı için AI'ya sorulmadı ve bulgu doğrulanmış sayılmadı — elle inceleyin.", "The response the unauthorized identity received is not available (empty or not recorded). With no evidence to assess, the AI was not asked and the finding is not counted as confirmed — review it manually.");
        put("f.sm.matrix.modelRefutedKept", "Yetki matrisi bu kimliğin erişmemesi gereken yanıtı aldığını gördü. AI bunu yanlış pozitif saydı ama yalnız model kararıyla ihlal gizlenmez — elle incele. AI gerekçesi: {0}", "The authorization matrix saw this identity receive a response it should not get. The AI called it a false positive, but a model's verdict alone does not hide a violation — review it by hand. AI reasoning: {0}");
        put("f.agent.xacct.confirmed", "Sahiplik kontrolü: ajanın aldığı yanıtta, çağıranın kendi yanıtında ve kontrol yanıtında olmayan {0} başka-sahip kimlik verisi var — çapraz-hesap erişimi kanıtla desteklendi.", "Ownership check: the response the agent obtained carries {0} owner-identity value(s) found neither in the caller's own response nor in the control — cross-account access is backed by evidence.");
        put("f.agent.xacct.review", "İnceleme gerekli — AI ajanının iddiası doğrulanmış sayılmadı: {0}", "Needs review — the AI agent's claim is not counted as confirmed: {0}");
        put("f.agent.xacct.aiNotConfirmed", "Sahiplik kanıtı var ama doğrulayıcı onaylamadı (kararsız ya da erişilemedi).", "There is ownership evidence, but the verifier did not confirm it (undecided or unavailable).");
        put("f.agent.xacct.not_judgeable", "Sahiplik kontrolü yapılamadı: yanıtın nasıl alındığı bilinmiyor ya da sahibin veya diğer kimliğin yanıtı boş.", "The ownership check could not run: it is unknown how the response was obtained, or the owner's or the other identity's response is empty.");
        put("f.agent.xacct.denied", "Kanıt gösterilen yanıt bir erişim izni değil (2xx değil ya da giriş / oturum-bitti sayfası).", "The cited response is not granted access (not a 2xx, or a sign-in / session-ended page).");
        put("f.agent.xacct.public_or_ignored", "Yanıt kontrol yanıtıyla aynı: uç nokta kimliği yok sayıyor ya da veri herkese açık/paylaşılan.", "The response equals the control response: the endpoint ignores the identifier, or the data is public/shared.");
        put("f.agent.xacct.own_data", "Yanıt, çağıranın kendi yanıtıyla aynı ve başka bir sahibe ait kimlik verisi taşımıyor — kendi verisi.", "The response equals the caller's own response and carries no other owner's identity data — it is the caller's own data.");
        put("f.agent.xacct.no_foreign_owner_data", "Yanıtta, çağıranın kendi yanıtında veya kontrolde olmayan bir sahip kimlik verisi (e-posta, IBAN, hesap/müşteri alanı) yok.", "The response carries no owner-identity data (e-mail, IBAN, account/customer field) that is absent from the caller's own response and the control.");
        put("f.agent.xacct.no_control", "Başka-sahip kimlik verisi görüldü ama aynı uç noktada bir kontrol yanıtı yok; herkese açık/paylaşılan veri dışlanamadı.", "Another owner's identity data was seen, but there is no control response on the same endpoint, so public/shared data cannot be ruled out.");
        put("f.agent.xacct.same_object_unproven", "İki kimlik aynı kişisel nesneyi aldı; ancak iki oturumun farklı hesaplar olduğu ve nesnenin meşru olarak paylaşılmadığı kanıtlanmadı.", "Two identities received the same personal object, but it is not proven that the two sessions are different accounts and that the object is not legitimately shared.");
        put("f.agent.xacct.scoped", "Diğer kimlik farklı bir içerik aldı: erişim kimliğe göre ayrılıyor.", "The other identity received different content: access is scoped per identity.");
        put("task.step.prepare.desc", "Kimlikler hazırlanır: login profilleri ve Proxy geçmişindeki oturumlar", "Identities are prepared: login profiles and sessions from Proxy history");
        put("task.step.crawl", "Gezinti", "Crawl");
        put("task.step.crawl.desc", "Her kimlikle gezilir: yalnız GET, riskli bağlantılar atlanır",
                "Walks the app with each identity's session: GET only, same host, risky links skipped");
        put("task.sum.crawl", "{0} kimlik, {1} istek: {2} adres, {3} betik", "{0} identities, {1} requests: {2} addresses, {3} scripts");
        put("task.sum.crawl.risky", "{0} riskli bağlantı atlandı", "{0} risky links skipped");
        put("task.sum.crawl.none", "Gezilecek sayfa yok (kapsam dışı ya da gönderilemedi)", "Nothing to crawl (out of scope or not sent)");
        put("task.step.surface.desc","Test edilecek uç noktalar seçilir", "Picks the endpoints to test");
        put("task.step.matrix.desc", "Her kimlik her uç noktada denenir: kim neye erişiyor", "Tries every identity on every endpoint: who reaches what");
        put("task.step.access.desc", "Bir hesap başka hesabın verisine ulaşabiliyor mu", "Can one account reach another account's data");
        put("task.step.heuristic.desc", "Deterministik modüller uç noktaları tarar", "The deterministic modules go over the endpoints");
        put("task.step.agent.desc", "AI ajanı kalan senaryoları dener", "The AI agent tries the remaining scenarios");
        put("task.ui.now.waiting", "Adım başlıyor…", "The step is starting…");
        put("task.ui.now.finished", "Görev bitti.", "The task is finished.");
        put("task.ui.now.stopped", "Görev durduruldu.", "The task was stopped.");
        put("task.ui.findings", "Bulgular", "Findings");
        put("task.ui.findings.confirmed", "Doğrulandı {0}", "Confirmed {0}");
        put("task.ui.findings.review", "İncele {0}", "To review {0}");
        put("task.ui.findings.none.running", "Henüz bulgu yok.", "No findings yet.");
        put("task.ui.findings.none.done", "Bu görevde bulgu çıkmadı.", "This task surfaced no findings.");
        put("task.ui.findings.none.partial", "Bulgu çıkmadı, ama her adım sonuna kadar çalışmadı: sonuç eksik olabilir.", "No findings, but not every step ran to its end: the result may be incomplete.");
        put("task.ui.findings.open", "Bulgular sekmesinde aç", "Open in Findings");
        put("task.ui.findings.tag.confirmed", "Doğrulandı", "Confirmed");
        put("task.ui.findings.tag.review", "İncele", "To review");
        put("task.ui.sev.critical", "Kritik", "Critical");
        put("task.ui.sev.high", "Yüksek", "High");
        put("task.ui.sev.medium", "Orta", "Medium");
        put("task.ui.sev.low", "Düşük", "Low");
        put("task.ui.sev.info", "Bilgi", "Info");
        put("task.ui.ai.local", "yerel", "local");
        put("task.ui.ev.why", "Neden", "Why");
        put("task.ui.ev.owner", "Sahibi ne aldı", "What the owner got");
        put("task.ui.ev.other", "Diğer hesap ne aldı", "What the other account got");
        put("task.ui.ev.control", "Kontrol isteği ne aldı", "What the control request got");
        put("task.ui.ev.evidence", "Kanıt", "Evidence");
        put("task.ui.ev.none", "Bu bulgu kayıtlı kanıt taşımıyor; Bulgular sekmesinde isteğine bakın.", "This finding carries no recorded evidence; see its request in the Findings tab.");
        put("task.ui.ev.noResponse", "(yanıt kaydedilmedi)", "(no response recorded)");
        put("task.ui.ev.emptyBody", "(boş gövde)", "(empty body)");
        put("task.ui.ev.more", "… ({0} karakter daha; tamamı Repeater'da / curl'de)", "… ({0} more characters; all of it in Repeater / curl)");
        put("task.ui.act.repeater", "Repeater'a gönder", "Send to Repeater");
        put("task.ui.act.curl", "curl olarak kopyala", "Copy as curl");
        put("task.ui.act.curl.none", "Bu bulgunun kanıt paketi yok; curl üretilecek kayıtlı istek dizisi bulunmuyor.", "This finding has no reproduction bundle, so there is no recorded request sequence to turn into curl.");
        put("task.ui.act.note", "Yeniden üretim notunu kopyala", "Copy reproduction note");
        put("task.ui.act.fp", "Yanlış pozitif", "False positive");
        put("task.ui.act.fp.tip", "Bulgular sekmesindeki gibi onay ister; işaretlenen bulgu raftan ve sayaçlardan çıkar.", "Asks for confirmation as in the Findings tab; the marked finding leaves the shelf and the counters.");
        put("task.ui.act.close", "Kapat", "Close");
        put("task.ui.act.sent", "Repeater'a gönderildi ({0} sekme).", "Sent to Repeater ({0} tabs).");
        put("task.ui.act.nothingToSend", "Gönderilecek kayıtlı istek yok.", "There is no recorded request to send.");
        put("task.ui.act.copied.curl", "curl komutları panoya kopyalandı (oturum bilgisi dahil).", "curl commands copied to the clipboard (session included).");
        put("task.ui.act.copied.note", "Yeniden üretim notu panoya kopyalandı (kimlik bilgileri gizlendi).", "Reproduction note copied to the clipboard (credentials redacted).");
        put("task.ui.act.failed", "Yapılamadı; ayrıntı eklenti hata çıktısında.", "That did not work; details are in the extension's error output.");
        put("run.endpointsScanned", "{0} / {1} uç tarandı", "{0} / {1} endpoints scanned");
        put("run.site.stopped", "Durduruldu — {0} bulgu", "Stopped — {0} findings");
        put("run.site.completed", "Tamamlandı — {0} bulgu", "Completed — {0} findings");
        put("run.running", "Çalışıyor: {0}", "Running: {0}");
        // ---- BurpExtender.java (38) ----
        put("dialog.pick.emptyHistory", "Proxy history boş. Önce hedefte gezinin, sonra tekrar deneyin.", "Proxy history is empty. Browse the target first, then try again.");
        put("dialog.pick.titleSuffix", "istek seç", "select a request");
        put("dialog.pick.selectLabel", "Proxy History'den bir istek seçin:", "Select a request from Proxy History:");
        put("dialog.pick.unparsable", "(çözümlenemeyen istek)", "(unparsable request)");
        put("dialog.pick.run", "Çalıştır", "Run");
        put("dialog.pick.selectOne", "Lütfen bir istek seçin.", "Please select a request.");
        put("dialog.pick.cancel", "İptal", "Cancel");
        put("dialog.everything.intro", "TAM OTOMATİK TARAMA — tek tıkla tüm kampanyalar arka planda çalışır:", "FULLY AUTOMATIC SCAN — one click runs every campaign in the background:");
        put("dialog.everything.line.det", "  • Deterministik modül taraması — bu istek + site ve proxy history (sezgisel katman açık)", "  • Deterministic module scan — this request + site and proxy history (heuristic layer is on)");
        put("dialog.everything.line.sitehunt", "  • AI site avı — site ve proxy history uçları üzerinde ajan (salt-okunur)", "  • AI site hunt — the agent over site and proxy-history endpoints (read-only)");
        put("dialog.everything.line.authmatrix", "  • Otomatik yetki matrisi — roller history ve login profillerinden", "  • Automatic authorization matrix — roles from history and login profiles");
        put("dialog.everything.line.aifw", "  • AI uygulama çatısı parmak izi (Langflow / Flowise / LangServe / Ollama; yalnız düz GET)", "  • AI application framework fingerprint (Langflow / Flowise / LangServe / Ollama; plain GETs only)");
        put("dialog.everything.line.access", "  • Erişim-kontrol koşusu — tek-kimlik IDOR, çapraz-sahip BOLA, zincir BOLA, ajan geçişi (AI)", "  • Access-control run — single-identity IDOR, cross-owner BOLA, chain BOLA, agent pass (AI)");
        put("dialog.everything.line.noai", "  • (AI yapılandırılmadı: IDOR / BOLA / ajan adımları ÇALIŞMAZ)", "  • (AI is not configured: the IDOR / BOLA / agent steps will NOT run)");
        put("dialog.everything.warning", "Hedefe aktif istekler gönderilir. Varsayılan salt-okunurdur (GET/HEAD/OPTIONS);\ndurum-değiştiren istekler için bir sonraki adımda AYRICA onay istenir.\nYalnızca test etmeye yetkili olduğunuz hedefte çalıştırın.", "Active requests are sent to the target. The default is read-only (GET/HEAD/OPTIONS);\nstate-changing requests need a SEPARATE confirmation in the next step.\nRun only against a target you are authorized to test.");
        put("dialog.everything.title", "Hepsini Tara — Onay", "Scan Everything — Confirm");
        put("dialog.common.proceed", "Devam edilsin mi?", "Proceed?");
        put("dialog.testenv.message", "AGRESİF MOD — durum-değiştiren istekler (POST / PUT / PATCH) de gönderilsin mi?\nYakalanmış bir POST yeniden gönderilir, bir PUT/PATCH nesnenin üzerine yeniden yazar: hedefte veri\noluşabilir / değişebilir. Bu YALNIZCA izole bir TEST ORTAMINDA güvenlidir.\nDELETE hiçbir modda gönderilmez.\n\nEVET  = burası bir test ortamı, durum-değiştiren testleri de yap.\nHAYIR = salt-okunur modda devam et (yalnız GET/HEAD/OPTIONS).", "AGGRESSIVE MODE — also send state-changing requests (POST / PUT / PATCH)?\nA captured POST is re-submitted and a PUT/PATCH rewrites the object: data on the target may be\ncreated / modified. This is safe ONLY in an isolated TEST ENVIRONMENT.\nA DELETE is never sent in any mode.\n\nYES = this is a test environment, run the state-changing tests too.\nNO  = continue read-only (GET/HEAD/OPTIONS only).");
        put("dialog.testenv.title", "Test Ortamı Onayı (agresif test)", "Test Environment Confirmation (aggressive testing)");
        put("dialog.scope.title", "Kapsam Dışı Hedef", "Target Out of Scope");
        put("dialog.scope.outOfScope", "'{0}' Burp hedef kapsamında (Target → Scope) DEĞİL.\n\nBu tarama o host'un tamamına aktif istek gönderir. Yalnızca test etmeye yetkili olduğunuz\nbir hedefse devam edin.\n\nYine de taransın mı?", "'{0}' is NOT in Burp's target scope (Target → Scope).\n\nThis scan sends active requests to that whole host. Continue only if you are authorized\nto test it.\n\nScan it anyway?");
        put("dialog.scope.manual", "{0} Burp hedef kapsamında (Target → Scope) değil.\n\nBaşlatmak için bu adres kapsama eklenecek ve ona aktif istek gönderilecek.\nYalnızca test etmeye yetkili olduğunuz bir hedefse devam edin.\n\nKapsama eklenip görev başlatılsın mı?", "{0} is not in Burp's target scope (Target → Scope).\n\nTo start, this address will be added to the scope and active requests will be sent to it.\nContinue only if you are authorized to test this target.\n\nAdd it to the scope and start the task?");
        put("dialog.intrusive.test.bruteforce", "Login Brute Force", "Login Brute Force");
        put("dialog.intrusive.test.fileupload", "File Upload", "File Upload");
        put("dialog.intrusive.test.ssrf", "Aktif SSRF (localhost / cloud metadata)", "Active SSRF (localhost / cloud metadata)");
        put("dialog.intrusive.test.cmdinjection", "Komut Enjeksiyonu (zamanlama)", "Command Injection (timing)");
        put("dialog.intrusive.message", "Şu AGRESİF testler etkin ve çalıştırılacak:\n  • {0}\n\nBu testler hesap kilitleme, dosya yükleme veya iç ağ erişimi riski taşır.\nYALNIZCA yetkili hedeflerde kullanın.\n\nDevam edilsin mi?", "The following AGGRESSIVE tests are enabled and will run:\n  • {0}\n\nThese tests risk account lockout, file upload, or internal network access.\nUse ONLY on authorized targets.\n\nProceed?");
        put("dialog.intrusive.title", "Agresif Test Onayı", "Aggressive Test Confirmation");
        put("dialog.addsession.prompt", "Bu oturum için rol adı girin (örn: Admin, User, Guest):", "Enter a role name for this session (e.g. Admin, User, Guest):");
        put("dialog.addsession.title", "Oturum Ekle", "Add Session");
        put("dialog.addsession.noTokens", "⚠️ Uyarı: Request'te token bulunamadı!", "⚠️ Warning: No token found in the request!");
        put("dialog.addsession.foundTokens", "📋 Bulunan Tokenlar:", "📋 Found Tokens:");
        put("dialog.addsession.success", "Oturum başarıyla eklendi!\n\nRol: {0}\nOturum: {1}{2}\n\nRoller 'Hepsini Tara' yetki matrisinde otomatik kullanılır (birden çok rol eklemek BOLA/yetki tespitini güçlendirir).", "Session added successfully!\n\nRole: {0}\nSession: {1}{2}\n\nRoles are used automatically in the 'Scan Everything' authorization matrix (adding multiple roles strengthens BOLA/authorization detection).");
        put("dialog.addsession.success.title", "Başarılı", "Success");
        put("dialog.loginprofile.prompt", "Bu login isteği hangi kimlik/rol için? (örn: user, admin)\nHedef: {0}", "Which identity/role is this login request for? (e.g. user, admin)\nTarget: {0}");
        put("dialog.loginprofile.title", "Login Profili Kaydet (şifreli)", "Save Login Profile (encrypted)");
        put("dialog.loginprofile.success", "Login profili ŞİFRELİ kaydedildi.\n\nHedef: {0}\nRol: {1}\n\nOturum düştüğünde araç bu isteği tekrarlayıp kendini yeniden login etmeyi dener. Aynı uygulamayı tekrar test ederken hazır gelir.", "Login profile saved ENCRYPTED.\n\nTarget: {0}\nRole: {1}\n\nWhen the session drops, the tool replays this request to try to re-login itself. It will be ready when you test the same application again.");
        put("dialog.loginprofile.success.title", "Kaydedildi", "Saved");
        put("dialog.loginprofile.error", "Login profili kaydedilemedi: {0}\n(OS keychain erişilemezse Ayarlar'dan master parola gerekir.)", "Could not save login profile: {0}\n(If the OS keychain is unavailable, a master password is required in Settings.)");
        put("dialog.common.error.title", "Hata", "Error");

        // =====================================================================
        //  Finding detail text (f.*) — bilingual description / evidence /
        //  exploitation / remediation emitted by the deterministic scan engine.
        //  Vulnerability TYPE names stay in English (industry standard) by design;
        //  only the human-readable prose is localised. Placeholders: {0},{1}...
        //  carry dynamic values (param, payload, status, byte counts) verbatim.
        // =====================================================================

        // --- InjectionModule (SQLi / XSS / Path Traversal / Command Injection) ---
        put("f.inj.ev", "Parametre: {0} | Yük: {1} | HTTP {2}", "Parameter: {0} | Payload: {1} | HTTP {2}");
        put("f.inj.exp", "Yük: {0}", "Payload: {0}");
        put("f.inj.sqli.desc", "'{0}' parametresine tek tırnak (') enjekte edildiğinde bir SQL hatası tetiklendi.", "A SQL error was triggered by injecting a single quote into '{0}'.");
        put("f.inj.sqli.rem", "Parametreli sorgular / hazırlanmış ifadeler (prepared statements) kullanın.", "Use parameterized queries / prepared statements.");
        put("f.inj.xss.desc", "Yük, '{0}' parametresi üzerinden çalıştırılabilir bir HTML bağlamına KODLANMADAN yansıtıldı.", "Payload reflected UNENCODED in an executable HTML context via '{0}'.");
        put("f.inj.xss.rem", "Bağlama duyarlı çıktı kodlaması uygulayın; CSP kullanın.", "Context-aware output encoding; CSP.");
        put("f.inj.trav.desc", "Yanıt, '{0}' parametresi üzerinden /etc/passwd içeriği barındırıyor (dizin geçişi / path traversal).", "Response contains /etc/passwd content via '{0}' (path traversal).");
        put("f.inj.trav.rem", "Dosya yollarını kanonikleştirin ve beyaz listeyle sınırlayın; kullanıcı girdisini asla dosya yolunda kullanmayın.", "Canonicalize and whitelist file paths; never use user input in paths.");
        put("f.inj.cmdi.desc", "Zaman tabanlı komut enjeksiyonu ORANTILI gecikmelerle doğrulandı: 'sleep {0}' yaklaşık {1}ms, 'sleep {2}' yaklaşık {3}ms gecikme ekledi (gecikme enjekte edilen sleep süresiyle ölçekleniyor — ağ titreşimini eler), '{4}' parametresinde.", "Time-based command injection confirmed by PROPORTIONAL delays: 'sleep {0}' added ~{1}ms and 'sleep {2}' added ~{3}ms (delay scales with the injected sleep — rules out network jitter) in '{4}'.");
        put("f.inj.cmdi.rem", "Kullanıcı girdisini asla kabuk komutlarına geçirmeyin; güvenli API'ler / izin listeleri kullanın.", "Never pass user input to shell commands; use safe APIs / allow-lists.");

        // --- MisconfigModule (security headers / cookies / banner / CORS) ---
        put("f.misc.headers.desc.api", "API/JSON yanıtı ({0}) önerilen güvenlik başlıklarını içermiyor: {1} — bunlar genellikle HTML sayfalarında bulunur ancak API rotalarında atlanır.", "API/JSON response ({0}) is missing recommended security headers: {1} — often present on HTML pages but omitted on API routes.");
        put("f.misc.headers.desc.html", "Yanıt önerilen güvenlik başlıklarını içermiyor: {0}.", "Response is missing recommended security headers: {0}.");
        put("f.misc.headers.ev", "Eksik: {0} | {1}", "Missing: {0} | {1}");
        put("f.misc.headers.exp", "Eksik başlıkları web sunucusu / framework katmanında ekleyin.", "Add the missing headers at the web server / framework layer.");
        put("f.misc.headers.rem", "API'ler dahil TÜM yanıtlar için CSP, X-Frame-Options, HSTS ve X-Content-Type-Options yapılandırın.", "Configure CSP, X-Frame-Options, HSTS and X-Content-Type-Options for ALL responses incl. APIs.");
        put("f.misc.cookie.desc", "'{0}' çerezi {1} bayrağı/bayrakları olmadan ayarlanmış.", "Cookie '{0}' is set without the {1} flag(s).");
        put("f.misc.cookie.exp", "Oturum çerezlerinde Secure ve HttpOnly bayraklarını ayarlayın.", "Set Secure and HttpOnly on session cookies.");
        put("f.misc.cookie.rem", "Hassas çerezlere Secure + HttpOnly (ve SameSite) ekleyin.", "Add Secure + HttpOnly (and SameSite) to sensitive cookies.");
        put("f.misc.banner.desc", "Sunucu bileşen/sürüm afişlerini ifşa ediyor (saldırganın parmak izi çıkarmasına yardımcı olur).", "Server discloses component/version banners (aids attacker fingerprinting).");
        put("f.misc.banner.exp", "Server/X-Powered-By sürüm afişlerini gizleyin.", "Suppress Server/X-Powered-By version banners.");
        put("f.misc.banner.rem", "Sürüm bilgisi taşıyan yanıt başlıklarını kaldırın veya genelleştirin.", "Remove or genericize version-bearing response headers.");
        put("f.misc.cors.desc.creds", "Sunucu, Access-Control-Allow-Origin başlığında rastgele bir Origin değerini KİMLİK BİLGİLERİNE izin vererek yansıtıyor (kökenler arası veri hırsızlığı).", "The server reflects an arbitrary Origin in Access-Control-Allow-Origin WITH credentials allowed (cross-origin data theft).");
        put("f.misc.cors.desc.plain", "Sunucu, Access-Control-Allow-Origin başlığında rastgele bir Origin değerini yansıtıyor.", "The server reflects an arbitrary Origin in Access-Control-Allow-Origin.");
        put("f.misc.cors.ev", "Gönderilen Origin: {0} → ACAO içinde yansıtıldı", "Sent Origin: {0} → reflected in ACAO");
        put("f.misc.cors.exp", "Güvenilir kökenleri izin listesine alın; rastgele Origin değerini asla kimlik bilgileriyle yansıtmayın.", "Whitelist trusted origins; never reflect arbitrary Origin with credentials.");
        put("f.misc.cors.rem", "CORS için bir izin listesi kullanın; ACAO yansıtmasından kaçının.", "Use an allow-list for CORS; avoid ACAO reflection.");

        // --- ContentDiscoveryModule (sensitive paths / component disclosure) ---
        put("f.disc.path.desc", "{0} yolu kimlik doğrulama olmadan erişilebilir (HTTP 200). Yönetim / yönetici veya hassas uç noktalar herkese açık erişilebilir olmamalıdır.", "The path {0} is reachable without authentication (HTTP 200). Admin / management or sensitive endpoints should not be publicly accessible.");
        put("f.disc.path.exp", "{0} adresine anonim olarak göz atın ve yüklendiğini doğrulayın.", "Browse to {0} anonymously and confirm it loads.");
        put("f.disc.path.rem", "Yolu IP izin listesi / kimlik doğrulama ile kısıtlayın; gerekmiyorsa kaldırın.", "Restrict the path by IP allow-list / authentication; remove it if not needed.");
        put("f.disc.tech.desc", "Kurulu bileşenler, sayfa kaynağındaki /App_Plugins/ referansları aracılığıyla ifşa ediliyor: {0}. Bu, hedefli CVE araştırmasına yardımcı olur.", "Installed components are disclosed via /App_Plugins/ references in page source: {0}. This aids targeted CVE research.");
        put("f.disc.tech.exp", "Sayfa kaynağını görüntüleyin ve /App_Plugins/ referanslarını listeleyin.", "View page source and enumerate /App_Plugins/ references.");
        put("f.disc.tech.rem", "/App_Plugins/ dizinine anonim erişimi kısıtlayın; yalnızca geliştirmeye yönelik araçları üretimden kaldırın.", "Restrict anonymous access to /App_Plugins/; remove dev-only tools from production.");

        // --- TransportModule (HTTP->HTTPS downgrade) ---
        put("f.trans.downgrade.desc", "80 numaralı bağlantı noktasındaki düz HTTP, HTTPS'e yönlendirmek yerine içerikle birlikte HTTP {0} döndürüyor. Trafik, herhangi bir TLS yükseltmesinden önce ele geçirilebilir (MitM).", "Plain HTTP on port 80 returns HTTP {0} with content instead of redirecting to HTTPS. Traffic could be intercepted (MitM) before any TLS upgrade.");
        put("f.trans.downgrade.desc.hsts", "HTTPS kökü zaten HSTS ({0}) ayarlıyor, bu nedenle etki yalnızca ilk ziyaret / preload olmayan istemcilerle sınırlıdır.", "The HTTPS root already sets HSTS ({0}), so impact is limited to first-visit / non-preloaded clients.");
        put("f.trans.downgrade.ev.noredir", "b (https'e 301/302 yönlendirmesi yok)", "b (no 301/302 to https)");
        put("f.trans.downgrade.ev.hsts", "HSTS mevcut", "HSTS present");
        put("f.trans.downgrade.exp", "http://{0}/ adresine istek gönderin ve https'e yönlendirme olmadığını doğrulayın.", "Request http://{0}/ and confirm there is no redirect to https.");
        put("f.trans.downgrade.rem", "Web sunucusunda HTTP->HTTPS yönlendirmesini 301 ile zorunlu kılın ve HSTS'i (preload ile) etkin tutun.", "Force HTTP->HTTPS with a 301 redirect at the web server and keep HSTS (with preload) enabled.");

        // --- HttpMethodModule (XST / OPTIONS) ---
        put("f.meth.xst.desc", "Sunucu {0} isteğine isteği YANSITARAK yanıt veriyor (Cross-Site Tracing). {0} yansıması, normalde HttpOnly olan başlıkları/çerezleri okumak için kötüye kullanılabilir.", "The server answers {0} by ECHOING the request (Cross-Site Tracing). {0} echo can be abused to read otherwise HttpOnly headers/cookies.");
        put("f.meth.xst.ev", " / -> HTTP 200 ve yanıt isteği yansıtıyor (Content-Type: {0})", " / -> HTTP 200 and the response echoes the request (Content-Type: {0})");
        put("f.meth.xst.exp", "/ adresine bir {0} isteği gönderin ve yanıtın istek satırını yansıttığını doğrulayın.", "Send a {0} request to / and confirm the response echoes the request line.");
        put("f.meth.xst.rem", "TRACE/TRACK yöntemlerini web sunucusunda devre dışı bırakın (IIS izin verilen fiiller, Apache TraceEnable off).", "Disable TRACE/TRACK at the web server (IIS allowed verbs, Apache TraceEnable off).");
        put("f.meth.options.desc", "OPTIONS, Allow başlığında potansiyel olarak tehlikeli HTTP yöntemleri ilan ediyor: {0}. Allow başlığı genellikle yanlıştır — bunu bir bulgu olarak değerlendirmeden önce fiilin gerçekten çalıştığını elle doğrulayın.", "OPTIONS advertises potentially dangerous HTTP methods in the Allow header: {0}. The Allow header is often inaccurate — confirm manually that the verb actually works before treating this as a finding.");
        put("f.meth.options.ev", " (ilan edildi, doğrulanmadı)", " (advertised, NOT confirmed)");
        put("f.meth.options.exp", "İlan edilen fiili (örn. PUT/DELETE) gönderin ve 405/501 olmayan bir yanıt aldığınızı doğrulayın.", "Send the advertised verb (e.g. PUT/DELETE) and confirm a non-405/501 response.");
        put("f.meth.options.rem", "İzin verilen HTTP yöntemlerini uygulamanın gerçekten ihtiyaç duyduklarıyla sınırlayın.", "Restrict allowed HTTP methods to those the application actually needs.");

        // --- AccessControlModule (auth bypass / JWT) ---
        put("f.access.bypass.desc", "Kaynak, \"{0}\" sonrasında neredeyse aynı bir gövdeyle HTTP 200 döndürdü — yetkilendirme zorunlu kılınmıyor olabilir. Yanıtın gerçekten korumalı/kimliği doğrulanmış içerik taşıdığını (kimlik doğrulamadan bağımsız sunulan herkese açık bir sayfa olmadığını) doğrulayın.", "Resource returned HTTP 200 after \"{0}\" with a near-identical body — authorization may not be enforced. Confirm the response actually contains protected/authenticated content (not a public page served regardless of auth).");
        put("f.access.bypass.ev", "{0} | HTTP {1} | {2}b (temel yanıt {3}b)", "{0} | HTTP {1} | {2}b (baseline {3}b)");
        put("f.access.bypass.exp", "Uç noktanın geçerli kimlik doğrulama/yetkilendirme gerektirdiğini doğrulayın.", "Verify the endpoint requires valid authentication/authorization.");
        put("f.access.bypass.rem", "Her istekte sunucu tarafında kimlik doğrulamayı zorunlu kılın; JWT imzasını ve algoritmasını doğrulayın.", "Enforce server-side auth on every request; validate JWT signature and algorithm.");

        // --- IdorModule ---
        put("f.idor.idor.desc", "Tanımlayıcının ({0}:{1} → {2}) değiştirilmesi HTTP 200 döndürdü ve kesinlikle geçersiz bir id'den (negatif kontrol) farklı, yani id dikkate alınıyor. Farklı bir kullanıcı/kiracı (tenant) nesnesinin ifşa edilip edilmediğini doğrulamak için yapay zeka gövdeleri karşılaştırır.", "Changing the identifier ({0}:{1} → {2}) returned HTTP 200 and differs from a definitely-invalid id (negative control), so the id is honoured. AI compares the bodies to confirm whether a different user/tenant object was exposed.");
        put("f.idor.idor.ev", "{0} ile değiştirildi | HTTP 200 | {1}b (temel yanıt {2}b) | negatif kontrol farklı", "Swapped to {0} | HTTP 200 | {1}b (baseline {2}b) | negative control differs");
        put("f.idor.idor.exp", "Kullanıcılar arası erişimi elle doğrulayın.", "Confirm cross-user access manually.");
        put("f.idor.idor.rem", "Sunucu tarafında nesne-bazlı yetkilendirmeyi (sahiplik kontrolleri) zorunlu kılın.", "Enforce per-object authorization (ownership checks) server-side.");
        put("f.idor.foreign", "Değiştirilen yanıt, bize/genel kaynağa ait olmayan yabancı sahip belirteçleri içeriyor (başka bir kullanıcı/kiracı verisi): {0}", "The tampered response contains foreign owner tokens that are not ours or public (another user/tenant's data): {0}");
        put("f.idor.ownership", "Hesap aitlik kontrolü eksikliği: '{0}' alanı (hesap/müşteri tanımlayıcısı) istemciden alınıp sunucu tarafında sahiplik doğrulaması (IsOwnAccount benzeri) yapılmadan işleniyor olabilir — başka bir müşterinin hesabını/verisini görüntüleme veya o hesap üzerinden işlem yapma riski (OWASP A01 – Broken Access Control / IDOR).", "Account-ownership validation gap: the '{0}' field (an account/customer identifier) is taken from the client and may be processed without a server-side ownership check (IsOwnAccount-style) — risk of viewing another customer's account/data or transacting on it (OWASP A01 – Broken Access Control / IDOR).");

        // --- ParamGuessModule ---
        put("f.pg.bac.desc", "Bildirilmemiş '{0}={1}' parametresinin eklenmesi, bunu yetkilendirme olmadan kabul eden bir uç noktada yanıtı değiştirdi ({2}b -> {3}b). Dahili/ayrıcalıklı verileri (dahili listeler, taslaklar, yönetici görünümleri) ifşa edebilir.", "Adding the undeclared parameter '{0}={1}' changed the response ({2}b -> {3}b) on an endpoint that accepted it without authorization. It may expose internal / privileged data (internal listings, drafts, admin views).");
        put("f.pg.bac.ev", "{0}={1} | {2}b -> {3}b", "{0}={1} | {2}b -> {3}b");
        put("f.pg.bac.exp", "Yanıtı parametre varken ve yokken karşılaştırın; kısıtlı veri ifşa edip etmediğini doğrulayın.", "Compare the response with and without the parameter; verify it exposes restricted data.");
        put("f.pg.bac.rem", "Görünürlük bayrakları için sunucu tarafında yetkilendirmeyi zorunlu kılın; istemcinin sağladığı ayrıcalık parametrelerini yok sayın.", "Enforce server-side authorization for visibility flags; ignore client-supplied privilege parameters.");

        // --- BruteForceModule ---
        put("f.bf.weakpw.desc", "Tahmin edilen/yaygın bir parola ('{0}') ile oturum açma başarılı oldu. Hesap zayıf, tahmin edilebilir bir kimlik bilgisi kullanıyor ve kimlik doğrulama kaba kuvvete açık.", "A login succeeded with a guessed/common password ('{0}'). The account uses a weak, predictable credential and authentication is brute-forceable.");
        put("f.bf.weakpw.ev", "password='{0}' -> HTTP {1} (kimlik doğrulanmış yanıt)", "password='{0}' -> HTTP {1} (authenticated response)");
        put("f.bf.weakpw.exp", "Erişimi doğrulamak için oturum açmayı listelenen parola ile tekrar oynatın.", "Replay the login with the listed password to confirm access.");
        put("f.bf.weakpw.rem", "Güçlü bir parola politikası zorunlu kılın (şirket/klavye kalıplarını engelleyin), MFA isteyin, N başarısız denemeden sonra hesabı kilitleyin.", "Enforce a strong password policy (block company/keyboard patterns), require MFA, lock accounts after N failures.");
        put("f.bf.noprotect.desc", "{0} ardışık oturum açma denemesi, herhangi bir hız sınırlama veya hesap kilitleme olmadan işlendi (HTTP 429 / kilitleme yanıtı yok). Bu ZAYIF bir sinyaldir — oturum açmanın CAPTCHA içermediğini ve gerçekçi sayıda denemeden sonra kilitleme uygulamadığını elle doğrulayın.", "{0} consecutive login attempts were processed with no rate-limiting or lockout (no HTTP 429 / lockout response). This is a WEAK signal — confirm manually that the login has no CAPTCHA and no lockout after a realistic number of attempts.");
        put("f.bf.noprotect.ev", "{0} deneme, 0 engellendi (düşük eşik — elle doğrulayın)", "{0} attempts, 0 blocked (low threshold — verify manually)");
        put("f.bf.noprotect.exp", "Sonuca varmadan önce daha fazla oturum açma denemesi yapın ve bir CAPTCHA ya da kilitleme olup olmadığını kontrol edin.", "Repeat more login attempts and check for a CAPTCHA or lockout before concluding.");
        put("f.bf.noprotect.rem", "Kimlik doğrulamada hesap kilitleme, hız sınırlama ve CAPTCHA uygulayın.", "Implement account lockout, rate limiting and CAPTCHA on authentication.");

        // --- CaptchaBypassModule ---
        put("f.cap.how.omit", "CAPTCHA parametresi KALDIRILMIŞ olarak", "with the CAPTCHA parameter REMOVED");
        put("f.cap.how.empty", "BOŞ bir CAPTCHA değeriyle", "with an EMPTY CAPTCHA value");
        put("f.cap.how.garbage", "GEÇERSİZ bir CAPTCHA değeriyle", "with a GARBAGE CAPTCHA value");
        put("f.cap.bypass.ev.strong", " · kimlik bilgisi/sonraki adıma ulaşıldı", " · credential/next-step reached");
        put("f.cap.bypass.ev.weak", " · referansla (baseline) aynı", " · same as baseline");
        put("f.cap.bypass.desc", "Uç nokta isteği {0} işledi — sunucu geçerli bir CAPTCHA talep etmek yerine kimlik bilgisi/sonraki adım işlemesine (HTTP {1}) ulaştı. CAPTCHA sunucu tarafında zorunlu kılınmıyor; bu nedenle bu işleme yönelik otomatik kaba kuvvet / kimlik bilgisi doldurma (credential stuffing) / toplu kötüye kullanımı mümkün kılmak için atlanabilir.", "The endpoint processed the request {0} — the server reached credential/next-step handling (HTTP {1}) instead of demanding a valid CAPTCHA. The CAPTCHA is not enforced server-side, so it can be skipped to enable automated brute-force / credential-stuffing / mass abuse of this action.");
        put("f.cap.bypass.ev", "{0} → HTTP {1} · {2}b (referans/baseline {3}b){4}", "{0} → HTTP {1} · {2}b (baseline {3}b){4}");
        put("f.cap.bypass.exp", "İsteği {0} tekrar oynatın ve CAPTCHA çözülmeden işlemin yine de devam ettiğini doğrulayın.", "Replay the request {0} and confirm the action still proceeds without solving the CAPTCHA.");
        put("f.cap.bypass.rem", "CAPTCHA token'ını HER gönderimde sunucu tarafında doğrulayın; eksik/boş/kullanılmış token'ları reddedin; token'ı tek kullanımdan sonra geçersiz kılın; katmanlı savunma olarak hız sınırlama/hesap kilitleme ekleyin.", "Validate the CAPTCHA token server-side on EVERY submission; reject missing/empty/used tokens; invalidate the token after a single use; add rate-limiting/lockout as defense in depth.");

        // --- FileUploadModule ---
        put("f.upl.unrestricted.desc.reflected", "Tehlikeli uzantıya sahip bir dosya kabul edildi (HTTP {0}). Yüklenen dosya adı/işaretçisi (marker) yanıtta yansıtıldı (bir erişim yolu mevcut; çalıştırma henüz kanıtlanmadı).", "A file with a dangerous extension was accepted (HTTP {0}). The uploaded filename/marker is reflected in the response (a retrieval path exists; execution still unproven).");
        put("f.upl.unrestricted.desc.unconfirmed", "Tehlikeli uzantıya sahip bir dosya kabul edildi (HTTP {0}). Tehlikeli uzantı kabul edildi (reddedilmedi); dosyanın depolandığını ve sunulduğunu/çalıştırıldığını doğrulayın.", "A file with a dangerous extension was accepted (HTTP {0}). The dangerous extension was accepted (no rejection); confirm the file is stored and served/executed.");
        put("f.upl.unrestricted.ev", "Tehlikeli uzantı yüklendi | HTTP {0}{1}", "Uploaded dangerous extension | HTTP {0}{1}");
        put("f.upl.unrestricted.ev.marker", " | işaretçi (marker) yansıtıldı", " | marker reflected");
        put("f.upl.unrestricted.exp", "Sunucuda çalıştırılabilir bir uzantıya sahip bir dosya yükleyin ve dosyanın depolanıp depolanmadığını VE sunulup/çalıştırılıp çalıştırılmadığını kontrol edin.", "Upload a file with a server-executable extension and check if it is stored AND served/executed.");
        put("f.upl.unrestricted.rem", "Uzantıları/içerik türlerini beyaz listeye alın, dosyaları web kök dizini dışında saklayın, dosya adlarını rastgele oluşturun.", "Whitelist extensions/content-types, store outside web root, randomize names.");


        // --- ErrorForcingModule (stack trace disclosure) ---
        put("f.err.stacktrace.desc", "Bozuk bir istek ({0}) HTTP {1} döndürdü ve ayrıntılı bir hata ile bir yığın izi (stack trace) / kaynak yolu / framework iç ayrıntıları sızdırdı. Bu durum, saldırganlara sunucu dosya yollarını ve bileşen ayrıntılarını ifşa eder.", "A malformed request ({0}) returned HTTP {1} with a verbose error leaking a stack trace / source path / framework internals. This exposes server file paths and component details to attackers.");
        put("f.err.stacktrace.ev.srcpath", "Kaynak yolu: {0} | ", "Source path: {0} | ");
        put("f.err.stacktrace.ev.trace", "İz: {0}", "Trace: {0}");
        put("f.err.stacktrace.exp", "Bozuk isteği yeniden gönderin ve sızdırılan yol/sınıf adlarını gözlemleyin.", "Replay the malformed request and observe the leaked path/class names.");
        put("f.err.stacktrace.rem", "Üretim ortamında ayrıntılı/geliştirici hata sayfalarını devre dışı bırakın; genel 500 yanıtları döndürün ve ayrıntıları yalnızca sunucu tarafında günlüğe kaydedin.", "Disable verbose/developer error pages in production; return generic 500s and log details server-side only.");

        // --- SsrfRedirectModule ---
        put("f.ssrf.openredirect.desc", "'{0}' parametresi, harici bir sunucuya yapılan yönlendirmeyi kontrol ediyor.", "The '{0}' parameter controls a redirect to an external host.");
        put("f.ssrf.openredirect.ev", "Yük: {0} | HTTP {1} | Location → evil.example", "Payload: {0} | HTTP {1} | Location → evil.example");
        put("f.ssrf.openredirect.exp", "Yönlendirme hedeflerini bir izin listesine göre doğrulayın.", "Validate redirect targets against an allow-list.");
        put("f.ssrf.openredirect.rem", "Yalnızca göreli veya beyaz listedeki yönlendirme URL'lerine izin verin.", "Only allow relative or whitelisted redirect URLs.");
        put("f.ssrf.ssrf.desc", "'{0}' parametresi bir iç/metadata URL'i getirdi (sunucu taraflı istek sahteciliği - SSRF).", "The '{0}' parameter fetched an internal/metadata URL (server-side request forgery).");
        put("f.ssrf.ssrf.ev", "Yük: {0} | metadata içeriği döndü", "Payload: {0} | metadata content returned");
        put("f.ssrf.ssrf.exp", "İç IP aralıklarını/metadata'yı engelleyin; bir çıkış (egress) izin listesi kullanın.", "Block internal IP ranges/metadata; use an egress allow-list.");
        put("f.ssrf.ssrf.rem", "Sunucu taraflı getirme hedeflerini doğrulayın ve kısıtlayın.", "Validate and restrict server-side fetch destinations.");



        // --- DetectionPipeline (attack chain / AI test wrapper labels) ---
        put("f.dp.chain.desc", "AI çok adımlı bir saldırı zinciri kurup yürüttü.\n\n{0}", "AI constructed and executed a multi-step attack chain.\n\n{0}");
        put("f.dp.chain.ev", "Zincir Yürütme Günlüğü:\n{0}", "Chain Execution Log:\n{0}");
        put("f.dp.chain.exp", "Zincir adımlarını elle doğrulayın.", "Verify the chain steps manually.");
        put("f.dp.chain.rem", "Durum doğrulaması ve güvenli iş akışı mantığı uygulayın.", "Implement state validation and secure workflow logic.");
        put("f.dp.aitest.ev", "Parametre: {0} | Yük: {1} | HTTP {2}", "Parameter: {0} | Payload: {1} | HTTP {2}");
        put("f.dp.aitest.vulnif", "\n\nZafiyet koşulu: {0}", "\n\nVulnerable if: {0}");
        put("f.dp.aitest.exp", "Yük: {0}", "Payload: {0}");

        // --- ScenarioAccessTester (cross-owner BOLA) ---
        put("f.sat.bola.desc", "'{0}' kimliği, {1} nesnesine ('{2}' tarafından kanıtlanabilir şekilde sahip olunan) erişti ve HTTP 200 yanıtı aldı. Nesne farklı bir kimliğe ait olduğundan bu, yetkisiz çapraz-sahip nesne erişimidir.", "Identity '{0}' accessed object {1} (provably owned by '{2}') and received HTTP 200. The object belongs to a different identity, so this is unauthorized cross-owner object access.");
        put("f.sat.bola.ev", "attacker={0} | victim={1} | object={2} | {3}", "attacker={0} | victim={1} | object={2} | {3}");
        put("f.sat.bola.exp", "Kurbanın nesne isteğini saldırganın oturumuyla tekrar oynatın ve veriyi doğrulayın.", "Replay the victim's object request with the attacker's session and confirm the data.");
        put("f.sat.bola.rem", "Sunucu tarafında nesne başına sahiplik denetimlerini zorunlu kılın (nesne, çağrıyı yapana ait olmalıdır).", "Enforce per-object ownership checks server-side (the object must belong to the caller).");
        put("f.sat.distinct.denied", "Farklı hesap kanıtı: '{0}', '{1}' kimliğinin başka bir nesnesinde yetki reddi (403/404) aldı — sahibi kendi nesnesinde reddedilmez, dolayısıyla '{0}' başka bir hesaptır.", "Distinct-account proof: '{0}' received an authorization denial (403/404) on another object of '{1}' — an owner is never refused its own object, so '{0}' is a different account.");
        put("f.sat.distinct.corroborated", "Farklı hesap kanıtı: '{0}' ile birlikte, ondan farklı bir hesap olduğu bilinen '{2}' de aynı nesneyi okuyabildi — ikisi birden sahibi olamaz, yani sahibi olmayan bir hesap nesneye erişti.", "Distinct-account proof: besides '{0}', identity '{2}' — known to be a different account — could read the same object. They cannot both be the owner, so a non-owner accessed it.");
        put("f.sat.distinct.identity", "Farklı hesap kanıtı: '{0}' ve '{1}' kimliklerinin kendi nesnelerindeki kimlik verileri (e-posta, müşteri/hesap/kullanıcı no) birbirinden tamamen farklı.", "Distinct-account proof: the identity data in the own objects of '{0}' and '{1}' (e-mail, customer / account / user ids) is completely different.");
        put("f.sat.sameaccount", "⚠ KANITLANAMADI: '{0}' kimliği, '{1}' kimliğine kayıtlı {2} nesneye erişti; ancak bu iki kimliğin FARKLI hesaplar olduğu kanıtlanamadı. İkisi aynı hesabın iki oturumuysa (ör. gezinirken kullanılan hesap ile login profili aynıysa) bu beklenen davranıştır ve bulgu geçersizdir. Farklı hesaplarsa uygulamada nesne-düzeyi yetkilendirme yoktur. Kesinleştirmek için ikinci bir hesabın login profilini ekleyip yeniden tarayın.", "⚠ NOT PROVEN: identity '{0}' accessed {2} object(s) recorded under identity '{1}', but the two could not be proven to be DIFFERENT accounts. If they are two sessions of one account (e.g. the login profile is for the account you browsed with), this is expected behaviour and not a finding. If they are different accounts, the application has no object-level authorization. To settle it, add a login profile for a second account and scan again.");
        put("f.sat.ownermatch", "Sahip-görünümü eşleşmesi: saldırganın aldığı gövde, nesnenin gerçek sahibinin gördüğüyle birebir aynı — çapraz-sahip erişim kanıtlandı (kendi verisi değil, genel kaynak değil).", "Owner-view match: the attacker's body is identical to what the object's real owner sees — cross-owner access proven (not the caller's own data, not a public resource).");
        put("f.sat.writeidor.desc", "'{0}' kimliği, '{3}' kimliğine ait {2} nesnesini {1} ile DEĞİŞTİREBİLDİ (saldırganın oturumuyla; geçerli id'de 2xx, geçersiz id'de reddedildi). Bu, yetkisiz çapraz-sahip YAZMA erişimidir — başka bir sahibin nesnesini değiştirme (okuma-IDOR'dan daha yüksek etki).", "Identity '{0}' was able to {1} object {2} owned by '{3}' (attacker's session; 2xx on the valid id, denied on an invalid id). This is unauthorized cross-owner WRITE access — modifying another owner's object (higher impact than read-IDOR).");
        put("f.sat.writeidor.ev", "attacker={0} | victim={1} | {2} object={3} | {4}", "attacker={0} | victim={1} | {2} object={3} | {4}");
        put("f.sat.writeidor.exp", "Kurbanın değiştirme isteğini (kendi gövdesiyle, idempotent) saldırganın oturumuyla tekrar oynatın; geçerli id'de 2xx ama geçersiz id'de ret → yazma yetkisi başka sahibin nesnesinde atlanıyor.", "Replay the victim's mutating request (its own body, idempotent) with the attacker's session; 2xx on the valid id but denied on an invalid id proves the write authorization is missing on another owner's object.");
        put("f.sat.writeidor.rem", "Sunucu tarafında her DEĞİŞTİRME (PUT/PATCH/DELETE) işleminde nesne-başına sahiplik yetkisini zorunlu kılın; istemciden gelen id'ye tek başına güvenmeyin.", "Enforce per-object ownership authorization on every mutating operation (PUT/PATCH/DELETE) server-side; never trust the client-supplied id alone.");
        put("f.sat.writeidor.note", "Kurbanın daha önce gönderdiği gövde aynen yeniden gönderildi. Uç zafiyetliyse nesne bu (belki eski) gövdeyle yeniden yazılmış olabilir; bu test yalnız test ortamı onayıyla çalışır.", "The body the victim had previously sent was re-sent unchanged. If the endpoint is vulnerable, the object may have been rewritten with that (possibly stale) body; this test runs only with the test-environment consent.");
        put("f.sat.writeidor.nocontrol", "⚠ Geçersiz-id kontrolü kurulamadı veya yanıt vermedi: 2xx tek başına yazma yetkisinin atlandığını KANITLAMAZ (uç id'yi yok sayıyor olabilir). Manuel doğrulayın.", "⚠ The invalid-id control could not be built or did not answer: a 2xx alone does NOT prove the write authorization is missing (the endpoint may ignore the id). Verify manually.");

        // --- ResponseAnalyzer (text-fallback deterministic findings) ---
        put("f.aiapp.desc", "{0} arayüzü/API'si tespit edildi ({1}). AI uygulama çatıları sık sık kimlik doğrulamasız dağıtılır ve kod-çalıştırma/dosya-okuma uç noktaları barındırır.", "An exposed {0} interface/API was detected ({1}). AI application frameworks are often deployed without authentication and expose code-execution/file-read endpoints.");
        put("f.aiapp.ev", "İmza yolu {0} → HTTP {1}; gövdede şu işaretlerin tümü var: {2}. Hassas uç nokta: {3}", "Signature path {0} → HTTP {1}; the body contains all of: {2}. Sensitive endpoint: {3}");
        put("f.aiapp.version.known", "Kurulu sürüm (çatının kendi yanıtından): {0}", "Installed version (from the framework's own response): {0}");
        put("f.aiapp.version.unknown", "Kurulu sürüm okunamadı.", "The installed version could not be read.");
        put("f.aiapp.reach.open", "Hassas uç nokta kimlik bilgisi olmadan HTTP 200 yanıtladı: kimlik doğrulamasız erişilebilir.", "The sensitive endpoint answered HTTP 200 without credentials: it is reachable unauthenticated.");
        put("f.aiapp.reach.handler", "Hassas uç nokta kimlik sorgulamadan isteği işleme/doğrulama aşamasına aldı (400/422/500): büyük olasılıkla kimlik doğrulama yok, kesin değil.", "The sensitive endpoint took the request to its handler/validation without an authentication challenge (400/422/500): probably unauthenticated, not certain.");
        put("f.aiapp.reach.exists", "Hassas uç nokta mevcut (HTTP 405). Düz bir GET, yalnız-POST bir uç noktanın korunup korunmadığını GÖSTERMEZ; erişim durumu doğrulanmadı.", "The sensitive endpoint exists (HTTP 405). A plain GET cannot show whether a POST-only endpoint is protected; its access state was NOT verified.");
        put("f.aiapp.reach.gated", "Hassas uç nokta kimlik doğrulama istiyor (401/403).", "The sensitive endpoint asks for authentication (401/403).");
        put("f.aiapp.reach.none", "Hassas uç noktadan anlamlı bir yanıt alınmadı; yalnızca çatının varlığı tespit edildi.", "No meaningful answer from the sensitive endpoint; only the framework's presence was established.");
        put("f.aiapp.vuln.header", "Bu çatının bilinen zafiyetleri:", "Known vulnerabilities of this framework:");
        put("f.aiapp.vuln.affected", "{0} ({1}) — etkilenen sürümler {2}; kurulu sürüm {3} bu aralıkta: ETKİLENİYOR.", "{0} ({1}) — affected versions {2}; installed version {3} is in range: AFFECTED.");
        put("f.aiapp.vuln.notaffected", "{0} — etkilenen sürümler {1}; kurulu sürüm {2} bu aralıkta değil.", "{0} — affected versions {1}; installed version {2} is not in range.");
        put("f.aiapp.vuln.unverified", "{0} ({1}) — etkilenen sürümler {2}. Kurulu sürüm okunamadığı için etkilenip etkilenmediği DOĞRULANMADI.", "{0} ({1}) — affected versions {2}. The installed version could not be read, so whether it is affected was NOT verified.");
        put("f.aiapp.exp", "Yalnızca düz GET istekleri gönderildi; hiçbir sömürü yükü gönderilmedi ve sömürü denenmedi.", "Only plain GET requests were sent; no exploit payload was sent and no exploitation was attempted.");
        put("f.aiapp.rem", "{0} çatısını internete kapatın (ağ segmentasyonu / VPN / zorunlu kimlik doğrulama); en son sürüme yükseltin; yönetim ve kod-çalıştırma uç noktalarını kısıtlayın.", "Remove the {0} framework from internet exposure (network segmentation / VPN / enforced authentication); upgrade to the latest version; restrict administrative and code-execution endpoints.");
        put("f.kev.note", "⚠ {0}, CISA Bilinen Sömürülen Zafiyetler (KEV) kataloğunda (eklenme: {1}) — öncelikli giderin.", "⚠ {0} is in the CISA Known Exploited Vulnerabilities (KEV) catalog (added {1}) — prioritise remediation.");

        // JS analysis (burp.recon.JsSurfaceScanner)
        put("f.js.secret.desc", "İstemciye gönderilen JavaScript içinde sabit kodlanmış bir {0} bulundu (değişken/anahtar: {1}). Sayfayı açan herkes bu değeri okuyabilir.", "A hard-coded {0} was found in JavaScript shipped to the client (variable/key: {1}). Anyone who loads the page can read it.");
        put("f.js.secret.ev", "Tür: {0}\nDeğer (maskeli): {1}\nKaynak: {2}", "Kind: {0}\nValue (masked): {1}\nSource: {2}");
        put("f.js.secret.exp", "Değer canlıysa saldırgan ilgili servise uygulamanın kimliğiyle erişebilir. Önce değerin geçerli olup olmadığını ve hangi yetkileri taşıdığını doğrulayın; tarayıcıda kullanılması amaçlanan kısıtlı anahtarlar (ör. kısıtlanmış Google Maps anahtarı) bulgu değildir.", "If the value is live, an attacker can reach the related service as the application. First confirm the value is valid and what it grants; restricted keys meant for browsers (e.g. a restricted Google Maps key) are not a finding.");
        put("f.js.secret.rem", "Sırrı istemci kodundan çıkarın ve sunucu tarafında tutun; açığa çıkmış değeri ele geçirilmiş sayıp hemen yenileyin (rotate). Tarayıcıda gerekli anahtarları alan adı/API kısıtlamasıyla sınırlayın.", "Remove the secret from client code and keep it server-side; treat the exposed value as compromised and rotate it now. Restrict keys that must live in the browser by referrer/API.");
        put("f.js.srcmap.desc", "Üretim ortamında {0} source map erişilebilir durumda. Source map, küçültülmüş JavaScript'in orijinal kaynak kodunu (dosya yapısı, yorumlar, iç API istemcileri) açığa çıkarır.", "{0} source map(s) are reachable in production. A source map exposes the original source behind the minified JavaScript (file tree, comments, internal API clients).");
        put("f.js.srcmap.ev", "Erişilebilen source map'ler:", "Reachable source maps:");
        put("f.js.srcmap.exp", "Saldırgan orijinal kaynaktan gizli uç noktaları, istemci tarafı yetki kontrollerini, iş kurallarını ve geliştirici yorumlarını okuyarak saldırı yüzeyini haritalar.", "An attacker reads hidden endpoints, client-side authorization checks, business rules and developer comments from the original source to map the attack surface.");
        put("f.js.srcmap.rem", "Üretim derlemesinde source map üretimini kapatın ya da .map dosyalarını yalnızca iç ağdan/kimlik doğrulamayla sunun; sourceMappingURL yorumlarını kaldırın.", "Disable source maps in production builds or serve .map files only internally / behind authentication; strip the sourceMappingURL comments.");
        put("f.js.internal.desc", "Üretim JavaScript'i {0} iç veya üretim dışı (dev/test/uat/staging, özel IP) host adına başvuruyor.", "Production JavaScript references {0} internal or non-production (dev/test/uat/staging, private IP) host(s).");
        put("f.js.internal.ev", "JavaScript'te geçen host'lar:", "Hosts named in the JavaScript:");
        put("f.js.internal.exp", "İç ağ yapısını ve üretim dışı ortamları ortaya çıkarır; bu ortamlar çoğu zaman daha zayıf korunur. Bu host'lar kapsam dışı olabilir — test etmeden önce kapsamı doğrulayın.", "Reveals the internal network layout and non-production environments, which are often less protected. These hosts may be out of scope — confirm scope before testing them.");
        put("f.js.internal.rem", "Ortama özgü adresleri derleme zamanında üretim yapılandırmasıyla değiştirin; üretim paketine dev/test adresleri girmesin.", "Replace environment-specific addresses with the production configuration at build time; keep dev/test addresses out of the production bundle.");
        put("js.log.mapExposed", "Açık source map: {0}", "Exposed source map: {0}");
        put("js.log.verified", "JS'ten bulunan uç doğrulandı: {0} (HTTP {1}) — site haritasına eklendi", "Endpoint from JS verified: {0} (HTTP {1}) — added to the site map");
        put("js.log.summary", "JS analizi: {0} betik · {1} API ucu ({2} geçmişte yok) · {3} GraphQL işlemi · {4} WebSocket · {5} alan adı", "JS analysis: {0} scripts · {1} API endpoints ({2} not in history) · {3} GraphQL operations · {4} WebSockets · {5} field names");
        put("js.log.requests", "JS adımı istekleri: {0} source map denemesi, {1} uç doğrulama isteği", "JS step requests: {0} source map attempts, {1} endpoint verification requests");
        put("js.log.unreadable", "{0} betik okunamadı (brotli/zstd sıkıştırma)", "{0} scripts could not be read (brotli/zstd compression)");
        put("js.log.endpoints", "JS'teki API uçları (ilk {0}):", "API endpoints in JS (first {0}):");
        put("js.log.graphql", "JS'teki GraphQL işlemleri:", "GraphQL operations in JS:");
        put("js.log.params", "Dikkat çeken alan adları:", "Notable field names:");
        put("task.sum.js", "JS: {0} betik, {1} yeni API ucu, {2} doğrulandı", "JS: {0} scripts, {1} new API endpoints, {2} verified");
        // ---- the task conversation (core) ----
        put("chat.notice.stopped", "Durduruldu. Yazarak kaldığı yerden sürdürebilirsin.", "Stopped. Write a message to carry on from here.");
        put("chat.notice.closed", "Burp kapandığı için yarıda kaldı. Yazarak kaldığı yerden sürdürebilirsin.", "Interrupted because Burp was closed. Write a message to carry on from here.");
        put("chat.notice.error", "Beklenmeyen hata: {0}", "Unexpected error: {0}");
        put("chat.notice.fruitless", "Üst üste {0} arama boş çıktı, boşa dönmemek için durdurdum. Ne deneneceğini yazarak sürdürebilirsin.", "{0} searches in a row found nothing, so I stopped it from going round in circles. Say what to try to carry on.");
        put("chat.notice.limit", "{0} adım sonunda durdum. Sürdürmek için \"devam et\" yaz.", "Stopped after {0} steps. Write \"go on\" to continue.");
        put("chat.notice.malformed", "Modelin yanıtı üç kez okunamadı. Tekrar dene ya da Ayarlar'dan başka bir model seç.", "The model's reply could not be read three times. Try again or pick another model in Settings.");
        put("chat.notice.loop", "Model aynı bilgiyi tekrar tekrar istedi, durdurdum. Daha somut bir adım yaz ya da daha güçlü bir model seç.", "The model kept asking for the same information, so I stopped it. Name a more concrete step or pick a stronger model.");
        put("chat.notice.timeout", "Model {0} saniyede yanıt vermedi. Tekrar dene ya da daha hızlı bir model seç.", "The model did not answer within {0} seconds. Try again or pick a faster model.");
        put("chat.notice.model", "Modele ulaşılamadı: {0}", "Could not reach the model: {0}");
        put("chat.tool.off", "Bu araç ayarlarda kapalı", "This tool is switched off in the settings");
        put("chat.goal.set", "Hedef kondu. Hedefe ulaşana ya da sen durdurana kadar sürer; \"/goal clear\" kaldırır.", "Goal set. It runs until the goal is reached or you stop it; \"/goal clear\" removes it.");
        put("chat.goal.cleared", "Hedef kaldırıldı.", "Goal removed.");
        // ---- the task conversation (tools): titles and one-line results ----
        put("chat.t.sitemap", "Site haritasını oku {0}", "Read the site map {0}");
        put("chat.t.traffic", "Trafikte ara {0}", "Search traffic {0}");
        put("chat.t.read", "Mesajı oku: {0}", "Read message {0}");
        put("chat.t.identities", "Kayıtlı kimliklere bak", "List saved identities");
        put("chat.t.compare", "Karşılaştır: {0} ile {1}", "Compare {0} with {1}");
        put("chat.t.findings", "Bulgulara bak", "List findings");
        put("chat.t.report", "Bulgu yaz: {0}", "File finding: {0}");
        put("chat.t.skill", "Beceri yükle: {0}", "Load skill: {0}");
        put("chat.t.repeater", "Repeater'da aç: {0}", "Open in Repeater: {0}");
        put("chat.t.scope", "Kapsama ekle: {0}", "Add to scope: {0}");
        put("chat.t.scan.crawl", "Oturumlu gezinti: {0}", "Signed-in crawl: {0}");
        put("chat.t.scan.javascript", "JavaScript analizi: {0}", "JavaScript analysis: {0}");
        put("chat.t.scan.identities", "Kimlikleri hazırla: {0}", "Prepare identities: {0}");
        put("chat.t.scan.matrix", "Yetki matrisi: {0}", "Authorization matrix: {0}");
        put("chat.t.scan.access", "Çapraz hesap erişimi: {0}", "Cross-account access: {0}");
        put("chat.scan.reads", "Çok sayıda istek gönderir. Yalnız GET, HEAD ve OPTIONS.", "Sends many requests. GET, HEAD and OPTIONS only.");
        put("chat.scan.writes", "Çok sayıda istek gönderir. POST, PUT ve PATCH de gider; hedefte veri değişebilir.", "Sends many requests, POST, PUT and PATCH included. Data on the target may change.");
        put("chat.scan.login", "Bu hesaplar kullanılır (giriş isteği POST olabilir); oturum bilgileri {1} adresine gider:\n{0}", "These accounts are used (a login request may be a POST); their sessions are sent to {1}:\n{0}");
        put("chat.scan.nologin", "Bu siteye ait kayıtlı hesap yok; yalnız Proxy geçmişindeki oturumlar kullanılır.", "No saved account belongs to this site; only sessions from Proxy history are used.");
        put("chat.scan.otheraccounts", "Başka siteye ait hesaplar kullanılmaz:\n{0}", "Accounts of another site are not used:\n{0}");
        put("chat.t.accounts", "Başka sitenin hesaplarını kullan: {0}", "Use another site's accounts: {0}");
        put("chat.r.accounts", "{0} hesaba izin verildi", "{0} accounts allowed");
        put("accounts.ask", "Bu hesaplar başka bir siteye ait:\n{0}\n\nİzin verirsen {1} taranırken bu hesaplarla giriş yapılır ve oturum bilgileri {1} adresine gönderilir.\nİzin yalnız {1} için ve eklenti yeniden yüklenene kadar geçerlidir.", "These accounts belong to another site:\n{0}\n\nIf you allow it, scans of {1} sign in with them and send their sessions to {1}.\nThe permission is for {1} only and lasts until the extension is reloaded.");
        put("accounts.ask.title", "Başka Sitenin Hesapları", "Accounts of Another Site");
        put("accounts.ask.without", "Bu hesaplar olmadan başla", "Start without them");
        put("accounts.ask.use", "{0} için de kullan", "Use them on {0} too");
        put("accounts.ask.cancel", "Vazgeç", "Cancel");
        put("accounts.skipped", "{0} kayıtlı hesap başka siteye ait; {1} için kullanılmadı.", "{0} saved accounts belong to another site; not used on {1}.");
        put("chat.scan.foreign", "{0} bu görevin hedefi değil ve istek veriyi değiştirebilir.", "{0} is not this task's target, and the request can change data.");
        put("chat.open.scope", "Onaylarsan {0} Burp'ün hedef kapsamına eklenir ve aşağıdaki istek gönderilir.", "If you approve, {0} is added to Burp's target scope and the request below is sent.");
        put("chat.r.endpoints", "{0} uç", "{0} endpoints");
        put("chat.r.nothing", "Bu hosttan henüz trafik yok", "No traffic from this host yet");
        put("chat.r.nomatch", "Eşleşme yok", "No match");
        put("chat.r.messages", "{0} mesaj", "{0} messages");
        put("chat.r.read", "{0} karakter", "{0} characters");
        put("chat.r.identities", "{0} kimlik", "{0} identities");
        put("chat.r.findings", "{0} bulgu", "{0} findings");
        put("chat.r.noresponse", "Yanıt gelmedi", "No response");
        put("chat.r.sameidentity", "Aynı hesapla tekrarlandı, erişim hakkında bir şey göstermez", "Replayed as the same account, shows nothing about access");
        put("chat.r.same", "Gövdeler aynı", "Same body");
        put("chat.r.different", "Gövdeler farklı", "Different body");
        put("chat.r.review", "bağımsız bir kanıt yok", "no independent proof");
        put("chat.r.refuted", "Kontrol bulguyu çürüttü, yazılmadı", "Refuted by the check, not filed");
        put("chat.r.objection", "AI kontrolü itiraz etti: {0}", "The AI check objected: {0}");
        put("chat.r.duplicate", "Yazılmadı: zaten kayıtlı ya da kapsam dışı tür", "Not filed: already recorded, or a type left to Burp");
        put("chat.r.filed", "Bulgu yazıldı", "Finding filed");
        put("chat.r.scan", "Bitti, {0} bulgu", "Done, {0} findings");
        put("chat.r.scope", "Kapsama eklendi", "Added to scope");
        put("chat.r.repeater", "Repeater'da açıldı", "Opened in Repeater");
        put("chat.goal.usage", "Kullanım: /goal ulaşılacak sonuç", "Usage: /goal the result to reach");
        put("chat.goal.achieved", "Hedefe ulaşıldı. {0}", "Goal reached. {0}");
        put("chat.goal.blocked", "Hedefe ulaşılamıyor. {0} Hedef duruyor; yazarak yönlendirebilirsin.", "The goal cannot be reached. {0} It is kept; write a message to redirect.");
        put("chat.goal.stalled", "Hedef ilerlemiyor: ajan üst üste araç kullanmadan yanıt verdi. Yazarak yönlendirebilirsin.", "The goal is stalled: the agent kept answering without using a tool. Write a message to redirect.");
        put("chat.skill.active", "Beceri etkin: {0}", "Skill active: {0}");
        put("chat.skill.unknown", "\"{0}\" adında bir beceri yok.", "There is no skill called \"{0}\".");
        // ---- the task conversation (screen) ----
        put("chat.ui.tasks", "Görevler", "Tasks");
        put("chat.ui.new", "Yeni görev", "New task");
        put("chat.ui.row.running", "Çalışıyor", "Running");
        put("chat.ui.row.waiting", "Onayını bekliyor", "Waiting for your approval");
        put("chat.ui.row.failed", "Hata verdi", "Failed");
        put("chat.ui.row.unread", "Yeni yanıt var", "New reply");
        put("chat.ui.row.idle", "Hazır", "Ready");
        put("chat.ui.menu.rename", "Yeniden adlandır", "Rename");
        put("chat.ui.menu.delete", "Sil", "Delete");
        put("chat.ui.rename.label", "Görevin adı", "Task name");
        put("chat.ui.delete.title", "Görevi sil", "Delete task");
        put("chat.ui.delete.running", "\"{0}\" hâlâ çalışıyor. Silersen durdurulur, konuşması da kalıcı olarak silinir. Silinsin mi?", "\"{0}\" is still running. Deleting it stops the work and removes the conversation for good. Delete it?");
        put("chat.ui.delete.idle", "\"{0}\" ve konuşması kalıcı olarak silinir. Bulguları Burp kapanana kadar Bulgular sekmesinde kalır. Silinsin mi?", "\"{0}\" and its conversation are removed for good. Its findings stay in the Findings tab until Burp closes. Delete it?");
        put("chat.keep.ok", "Görevler bu bilgisayarda şifreli saklanır. {0} gün kullanılmayan görev silinir.", "Tasks are kept encrypted on this computer. A task unused for {0} days is deleted.");
        put("chat.keep.no_key", "Şifreleme anahtarı alınamadı, görevler Burp kapanınca silinir.", "There is no encryption key, so tasks are lost when Burp closes.");
        put("chat.keep.no_project", "Burp projesinin adı okunamadı, görevler Burp kapanınca silinir.", "The name of the Burp project could not be read, so tasks are lost when Burp closes.");
        put("chat.keep.in_use", "Bu projenin görevleri başka bir Burp penceresinde açık. Eski görevler burada gösterilmiyor.", "This project's tasks are open in another Burp window. Earlier tasks are not shown here.");
        put("chat.keep.unreadable", "Kayıtlı bazı görevler açılamadı. Dosyaları silinmedi.", "Some saved tasks could not be opened. Their files were not deleted.");
        put("chat.keep.not_saved", "Görevler kaydedilemedi. Ayrıntı eklentinin Errors sekmesinde.", "Tasks could not be saved. See the extension's Errors tab.");
        put("chat.ui.send", "Gönder", "Send");
        put("chat.ui.enqueue", "Sıraya ekle", "Queue");
        put("chat.ui.stop", "Durdur", "Stop");
        put("chat.ui.stopping", "Durduruluyor…", "Stopping…");
        put("chat.ui.input", "Ne yapılmasını istediğini yaz. Komutlar için / yaz.", "Write what you want done. Type / for commands.");
        put("chat.ui.input.name", "Mesaj", "Message");
        put("chat.ui.target", "Hedef", "Target");
        put("chat.ui.target.none", "Hedef yok: adresi mesaja yaz", "No target: name it in a message");
        put("chat.ui.mode", "Kontrol modu", "Control mode");
        put("chat.ui.mode.manual", "Manuel", "Manual");
        put("chat.ui.mode.smart", "Akıllı", "Smart");
        put("chat.ui.mode.autonomous", "Otonom", "Autonomous");
        put("chat.ui.mode.manual.desc", "Hedefe gidecek her istek önce sana sorulur.", "You are asked before every request to the target.");
        put("chat.ui.mode.smart.desc", "Okuma istekleri sorulmadan gider. Taramalar ve veri değiştirebilecek istekler sorulur.", "Read requests go out without asking. You are asked before scans and requests that can change data.");
        put("chat.ui.mode.autonomous.desc", "Sormadan ilerler. Yalnız veri değiştirebilecek istekler sorulur.", "Works without asking. You are asked only before requests that can change data.");
        put("chat.ui.mode.autonomous.test.desc", "Sormadan ilerler. Test ortamında veri değiştirebilecek istekleri de sormadan gönderir.", "Works without asking. In a test environment it also sends requests that can change data.");
        put("chat.ui.testenv", "Test ortamı", "Test environment");
        put("chat.ui.testenv.tip", "Hedef bir test ortamıysa işaretle. Veri değiştirebilecek istekler o zaman seçtiğin moda göre gönderilir.", "Tick this when the target is a test environment. Requests that can change data then follow the selected mode.");
        put("chat.ui.testenv.reset", "Hedef değiştiği için test ortamı işareti kaldırıldı.", "The target changed, so the test environment box was cleared.");
        put("chat.ui.slash.goal", "Görev hedefi koy, ulaşılana kadar çalışır", "Set a goal, works until it is reached");
        put("chat.ui.slash.skill", "Beceri", "Skill");
        put("chat.ui.queue", "Sırada {0} mesaj var", "Messages in the queue: {0}");
        put("chat.ui.queue.held", "Bu mesajlar bekletiliyor. Göndermek için \"Şimdi çalıştır\"a bas.", "These messages are on hold. Press \"Run now\" to send one.");
        put("chat.ui.queue.now", "Şimdi çalıştır", "Run now");
        put("chat.ui.queue.remove", "Kaldır", "Remove");
        put("chat.ui.goal", "Görev hedefi:", "Goal:");
        put("chat.ui.goal.remove", "Görev hedefini kaldır", "Remove goal");
        put("chat.ui.details", "Ayrıntılar", "Details");
        put("chat.ui.details.hide", "Gizle", "Hide");
        put("chat.ui.details.request", "İstek", "Request");
        put("chat.ui.details.response", "Yanıt", "Response");
        put("chat.ui.details.empty", "(boş)", "(empty)");
        put("chat.ui.details.repeater", "Repeater'a gönder", "Send to Repeater");
        put("chat.ui.capped", "… {0} karakter daha var, burada gösterilmiyor.", "… {0} more characters are not shown here.");
        put("chat.ui.group", "{0} araç çalıştı", "{0} tools ran");
        put("chat.ui.group.failed", "{0} tanesi tamamlanmadı", "{0} did not complete");
        put("chat.ui.group.show", "Göster", "Show");
        put("chat.ui.approval", "Onayın gerekiyor", "Your approval is needed");
        put("chat.ui.approval.write", "Bu istek hedefteki veriyi değiştirebilir.", "This request can change data on the target.");
        put("chat.ui.approval.scan", "Bu işlem hedefe çok sayıda istek gönderir.", "This sends many requests to the target.");
        put("chat.ui.approval.yes", "Onayla", "Approve");
        put("chat.ui.approval.task", "Bu görev için onayla", "Approve for this task");
        put("chat.ui.approval.task.tip", "Bu görevde aynı türden işlemler bir daha sorulmaz.", "You will not be asked again for the same kind of action in this task.");
        put("chat.ui.approval.no", "Reddet", "Reject");
        put("chat.ui.approval.redirect", "Reddet ve yerine ne yapılacağını yaz", "Reject and say what to do instead");
        put("chat.ui.approval.redirect.send", "Reddet ve yönlendir", "Reject and redirect");
        put("chat.ui.approval.approved", "Onayladın", "You approved");
        put("chat.ui.approval.rejected", "Reddettin", "You rejected");
        put("chat.ui.approval.cancelled", "Yanıtlanmadan durduruldu", "Stopped before you answered");
        put("chat.ui.finding.verified", "Doğrulandı", "Verified");
        put("chat.ui.finding.review", "İnceleme gerekiyor", "Needs review");
        put("chat.ui.finding.fp", "Yanlış pozitif", "False positive");
        put("chat.ui.finding.open", "Bulgular'da aç", "Open in Findings");
        put("chat.ui.status.running", "Çalışıyor · {0}. adım · {1} · {2}", "Working · step {0} · {1} · {2}");
        put("chat.ui.status.model", "model yanıtlıyor ({0} sn)", "the model is answering ({0} s)");
        put("chat.ui.status.tool", "araç çalışıyor", "a tool is running");
        put("chat.ui.status.waiting", "Onayını bekliyor: yukarıdaki karttan seç", "Waiting for you: choose on the card above");
        put("chat.ui.status.done", "Bitti, sıra sende", "Done, your turn");
        put("chat.ui.status.stopped", "Durduruldu", "Stopped");
        put("chat.ui.status.failed", "Hatayla durdu", "Stopped by an error");
        put("chat.ui.status.stuck", "Aramalar boş çıktığı için durdu", "Stopped because the searches found nothing");
        put("chat.ui.status.limit", "Adım sınırında durdu", "Stopped at the step limit");
        put("chat.ui.status.took", "{0} adım, {1} (model {2})", "{0} steps, {1} (model {2})");
        put("chat.ui.time.s", "{0} sn", "{0} s");
        put("chat.ui.time.m", "{0} dk {1} sn", "{0} min {1} s");
        put("chat.ui.goon", "Devam et", "Go on");
        put("chat.ui.goon.msg", "devam et", "go on");
        put("chat.ui.jump", "Yeni içerik var, sona git", "New content, go to the end");
        put("chat.ui.empty.title", "Bu görevde ne yapalım?", "What should this task do?");
        put("chat.ui.empty.sub", "Bir öneri seç ya da kendin yaz. Göndermeden önce metni değiştirebilirsin.", "Pick a suggestion or write your own. You can edit the text before sending it.");
        put("chat.ui.start.map", "Hedefin haritasını çıkar", "Map the target");
        put("chat.ui.start.map.msg", "Hedefin uygulama haritasını çıkar: hangi uçlar var, hangileri giriş istiyor, önce nereye bakmalıyız?", "Map the target application: which endpoints exist, which need a login, and where should we look first?");
        put("chat.ui.start.access", "Hesaplar arası erişim açıklarını ara", "Look for access-control holes between accounts");
        put("chat.ui.start.access.msg", "Kayıtlı hesapları karşılaştır ve bir hesabın başka bir hesabın verisine erişebildiği uçları bul.", "Compare the saved accounts and find endpoints where one account can reach another account's data.");
        put("chat.ui.start.js", "JavaScript içindeki gizli uçları bul", "Find hidden endpoints in the JavaScript");
        put("chat.ui.start.js.msg", "Hedefin JavaScript dosyalarını incele ve arayüzde görünmeyen API uçlarını bul.", "Analyse the target's JavaScript files and find API endpoints that the interface does not show.");
        put("chat.ui.start.review", "Eklediğim isteği incele", "Review the request I attached");
        put("chat.ui.start.review.msg", "Eklediğim isteği incele: hangi açıklar olabilir, nasıl doğrularız?", "Review the request I attached: which weaknesses are possible and how do we verify them?");
        put("chat.ui.fullscan", "Tam otomatik tarama", "Fully automatic scan");
        put("chat.ui.settings", "Ayarları aç", "Open settings");
        put("f.ra.serverver.desc", "Yanıtta sunucu sürümü ifşa edildi: {0}", "Server version disclosed in response: {0}");
        put("f.ra.serverver.ev", "Server: {0}", "Server: {0}");
        put("f.ra.serverver.exp", "Saldırganlar bu sürümdeki bilinen zafiyetleri araştırabilir.", "Attackers can search for known vulnerabilities in this version");
        put("f.ra.serverver.rem", "Sunucu yapılandırmasında sürüm bilgisini gizleyin.", "Hide version information in server configuration");
        put("f.ra.techstack.desc", "X-Powered-By başlığı şunu açığa çıkarıyor: {0}", "X-Powered-By header reveals: {0}");
        put("f.ra.techstack.ev", "X-Powered-By: {0}", "X-Powered-By: {0}");
        put("f.ra.techstack.exp", "Saldırganlar teknolojiye özgü zafiyetleri hedefleyebilir.", "Attackers can target technology-specific vulnerabilities");
        put("f.ra.techstack.rem", "Sunucu yapılandırmasından X-Powered-By başlığını kaldırın.", "Remove X-Powered-By header from server configuration");
        put("f.ra.sqlerr.desc", "Yanıtta MySQL hata mesajları görünüyor.", "MySQL error messages visible in response");
        put("f.ra.sqlerr.ev", "Yanıtta MySQL hatası tespit edildi", "MySQL error detected in response");
        put("f.ra.sqlerr.exp", "SQL enjeksiyonu zafiyetine işaret edebilir.", "May indicate SQL injection vulnerability");
        put("f.ra.sqlerr.rem", "Uygun hata yönetimi uygulayın ve ayrıntılı hata mesajlarını devre dışı bırakın.", "Implement proper error handling and disable detailed error messages");

        // --- ScanManager (authorization matrix) ---
        put("f.sm.authzmatrix.exp", "Yetki matrisi ile tespit edildi", "Detected via the authorization matrix");

        // --- AccessOracle (authorization-matrix violations V1/V2/V3) ---
        put("f.ao.v1.ev", "anonim (kimlik doğrulamasız) -> HTTP {0}, korumalı yolda", "anonymous (no auth) -> HTTP {0} on protected path");
        put("f.ao.v1.desc", "{0} {1} uç noktası, kimliği doğrulanmamış bir istemciye içerik döndürüyor. Korumalı bir kaynağa oturum olmadan erişilebiliyor.", "The endpoint {0} {1} returns content to an unauthenticated client. A protected resource is reachable with no session.");
        put("f.ao.v1.rem", "Bu rota için sunucu tarafında kimlik doğrulama/yetkilendirme zorunlu kılın; arayüze (UI) güvenmeyin.", "Require authentication/authorization server-side for this route; do not rely on the UI.");
        put("f.ao.v2.ev", "'{0}' rolü (seviye {1}) -> HTTP {2}, ayrıcalıklı yolda", "role '{0}' (rank {1}) -> HTTP {2} on privileged path");
        put("f.ao.v2.ev.many", "{0} rolleri (en düşük seviye {1}) -> HTTP {2}, ayrıcalıklı yolda; gösterilen yanıt: '{3}'", "roles {0} (lowest rank {1}) -> HTTP {2} on privileged path; response shown: '{3}'");
        put("f.ao.v2.desc", "Düşük ayrıcalıklı bir rol, bir yönetim/ayrıcalıklı uç noktaya ({0} {1}) erişiyor. İşlev düzeyinde erişim denetimi eksik.", "A low-privilege role accesses a management/privileged endpoint ({0} {1}). Function-level access control is missing.");
        put("f.ao.v2.rem", "Ayrıcalıklı rotalarda sunucu tarafında rol tabanlı yetkilendirmeyi zorunlu kılın.", "Enforce role-based authorization on privileged routes server-side.");
        put("f.ao.v3.ev", "'{0}' ve '{1}' rolleri aynı nesne-uçlu kaynağa erişiyor (AI içerik karşılaştırması)", "roles '{0}' & '{1}' access the same object-bearing resource (AI body comparison)");
        put("f.ao.v3.desc", "Nesne referanslı bir uç noktaya ({0} {1}) iki farklı kimlik erişebiliyor; çapraz kullanıcı/kiracı erişimini doğrulamak için AI yanıt gövdelerini karşılaştırır.", "An object-referencing endpoint ({0} {1}) is reachable by two different identities; AI compares the response bodies to confirm cross-user/tenant access.");
        put("f.ao.v3.rem", "Nesne başına sahiplik denetimlerini zorunlu kılın (nesne, çağrıyı yapana ait olmalıdır).", "Enforce per-object ownership checks (the object must belong to the caller).");

    }
}
