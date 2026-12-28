# 🛡️ AppSecHunter

<div align="center">

![Version](https://img.shields.io/badge/version-2.3-blue.svg)
![Java](https://img.shields.io/badge/Java-8-orange.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Compatible-red.svg)

**Burp Suite için ajan-tabanlı, AI-hakemli güvenlik testi**

[İngilizce (English)](README.md) · **🇹🇷 Türkçe**

</div>

---

## 🤖 Kendi modelinle Burp AT tarzı ajan

PortSwigger'ın Burp AT'si testi Burp'ün araçlarıyla planlayıp yürütür; PortSwigger'ın AI altyapısında çalışır ve AI kredisiyle ücretlendirilir (Professional lisansla aylık bir başlangıç kotası, sonrası paket veya ek kredi). AppSec Hunter aynı çalışma biçimini **senin seçtiğin modelle** sunmayı hedefler: kendi makinendeki yerel model (Ollama, LM Studio, llama.cpp, vLLM) ya da Anthropic, OpenAI, Gemini, Azure OpenAI, OpenRouter, Mistral gibi sağlayıcılar için kendi API anahtarın.

- **Maliyet**: kredi yok; yerel modelde kendi donanımın, bulutta kendi sağlayıcı faturan.
- **Gizlilik**: yerel modelde trafik makineden çıkmaz; bulut çağrılarında sırlar önce maskelenir.
- **Aynı giriş noktaları**: sağ tık ile **Seçimi açıkla**, **Bu isteği keşfet**, **Bu bulguyu incele**; Manuel/Akıllı/Otonom ajan modları ve kendi Markdown becerilerin.
- **Ölçüm**: tespit kalitesi henüz ölçülmedi; [Juice Shop karşılaştırması](docs/benchmark.md) çalıştırılmaya hazır, sonuç tablosu boş.

Burp AT bilgileri PortSwigger'ın Aralık 2026 belgelerinden alınmıştır. AppSec Hunter bağımsız bir projedir, PortSwigger ile ilişkisi yoktur.

## 📋 Genel Bakış

**AppSecHunter**, hızlı ve deterministik bir OWASP tarama motorunu; triyaj, hakemlik (adjudication), erişim-kontrol matrisi ve yerleşik bir güvenlik asistanı için tam bir **ajan-tabanlı AI katmanıyla** birleştiren bir Burp Suite eklentisidir. **Bulut** (OpenAI-uyumlu) veya **yerel** AI modelleriyle (Ollama / LM Studio / llama.cpp) çalışır — böylece trafiğiniz makinenizden çıkmayabilir.

### 🆕 v2.3 ile gelenler
- **Güvenlik düzeltmesi, v2.2 ve öncesini güncelleyin:** bir tarama, başka bir siteye ait kayıtlı hesaplarla giriş yapıp oturumlarını hedefe gönderebiliyordu. Hesap artık yalnız kendi sitesinde kullanılır; başka bir adreste kullanmak için önce sana sorulur.
- **Adresten başlama:** siteyi yazman yeter, önce Proxy trafiği gerekmez.
- **Görev ne yaptığını gösterir:** adım, geçen süre, onay bekliyor, bitti. **Durdur** giriş işlemlerini de keser.

### v2.2 ile gelenler
- **Görev sekmesi artık bir sohbet:** ne test edileceğini yazarsın; ajan site haritasını, Proxy geçmişini, Repeater'ı ve hazır kontrolleri kullanır, riskli istekleri göndermeden önce tam halini gösterip sorar. Proxy boşken de başlar: "example.com test et" yazman yeter, ilk sayfayı ajan açar (kapsam dışıysa önce sorar). Mesaj kutusunun üstündeki satır çalıştığını, onay beklediğini ya da bittiğini ve sürenin ne kadarının modele gittiğini gösterir.
- **Görevler Burp yeniden açılınca geri gelir:** proje başına, şifreli (macOS). Hiçbir şey kendiliğinden çalışmaz, eski onaylar geçmez, 90 gün kullanılmayan görev silinir.
- **JavaScript analizi ve oturumlu gezinti:** arayüzde görünmeyen API uçlarını, gömülü sırları ve source map'leri bulur.
- **Yeni beceriler:** API güvenliği ve web cache deception.
- **Tespit düzeltmeleri:** ayrıntılar [değişiklik günlüğünde](README.md#-changelog) (İngilizce).

Araç, Burp'ün kendi tarayıcısının **iyi yapamadığı** alana odaklanır: **IDOR / BOLA / BAC (kırık erişim kontrolü)**.

> ⚠️ Aktif ve otonom tarama gerçek saldırı istekleri gönderir. **Yalnızca test etmeye yetkili olduğunuz sistemlerde** kullanın.

---

## 🧪 Durum ve sınırlar

Bu, ölçülmüş bir ürün değil, çalışan bir araştırma aracıdır.

- **Doğrulanan:** JDK 8 ile derlenir; birim testleri (`./gradlew test`, JDK 12) saf karar mantığını kapsar (hangi HTTP metodunun gönderilebileceği, WAF devre-kesicisi, erişim-kontrol kapısı, oturum/giriş sayfası tespiti, Türkçe yerel ayar dahil sınıflandırma, "farklı hesap" kanıtı, kimlik bilgisi redaksiyonu).
- **Doğrulanmayan:** **Tespit kalitesi ölçülmedi.** [`docs/benchmark.md`](docs/benchmark.md) bir puan kartı tanımlar ama koşu geçmişi boştur; precision/recall rakamı yoktur. Her bulguyu doğrulanması gereken bir ipucu olarak ele alın. Canlı kullanım sınırlı: v2.2, Burp Suite Community 2023.3.3'te küçük deneme sunucularına karşı denendi; v2.3, Burp Suite Professional'da tek bir gerçek web uygulamasında kısa süre, salt okunur ve oturum açmadan denendi. Canlıda denenmeyenler: baştan sona Tam Tarama, orada oturum açmış iki hesapla tarama ve Burp yeniden başlayınca görevlerin gerçek macOS Anahtar Zinciri'yle geri gelmesi.
- **Bilinen sınırlar:** tek-kimlik IDOR yalnız sayısal id değiştirir ve adayı ancak AI onayından sonra raporlar; çapraz-sahip BOLA bir bulguyu ancak iki kimliğin farklı hesap olduğu kanıtlanınca kesinleştirir (pratikte en az iki hesabın login profili gerekir); POST ile okuma yapan API'ler yalnız test-ortamı onayıyla test edilir; çıplak 403 ile engelleyen bir WAF devre-kesici tarafından fark edilmez; sırlar yalnız bulut sağlayıcılarına giden istemlerde maskelenir; küçük yerel modeller (8B) ekili bir açığı bazı denemelerde kaçırıyor; token ya da maliyet kotası yok. Ayrıntı: [README.md](README.md#-status-and-limitations).

---

## ✨ Öne Çıkanlar

- 🔓 **Sahiplik-farkında IDOR/BOLA** (`OwnershipOracle`) — public-kaynak + kendi-verisi ayırt ediciler en büyük iki IDOR yanlış-pozitifini eler; bir aday yalnızca yanıtta başka bir sahibin kimlik verisi varsa ve AI onaylarsa raporlanır. İç içe / dizi JSON id'lerini (`{"account":{"id":…}}`, `[{"orderId":…}]`) ve onaya bağlı **write-IDOR**'u (PUT/PATCH + durum oracle'ı) da kapsar. DELETE hiçbir zaman tekrar oynatılmaz.
- 🔐 **Yetki Matrisi** — proxy geçmişinden oturumları otomatik keşfeder, rol × endpoint matrisi kurar (hücreler: GRANTED / DENIED / ERROR) ve üç kuralla aday ihlal çıkarır: anonim korumalı yola erişiyor · düşük rol ayrıcalıklı yola erişiyor · iki kimlik kişisel veri içeren aynı nesneyi alıyor (incele-gerekli). CSV/HTML dışa aktarım.
- 🎯 **Senaryo-tabanlı BOLA/IDOR** — geçmişten bir nesne haritası (`AccessModel`: hangi kimlik hangi nesneye 200 ile erişti) kurup her nesneyi diğer kimliklerle tekrar oynatır (`ScenarioAccessTester`), ajan da aynı model üzerinde çalışır. Sonuç yalnızca iki kimliğin **farklı hesap olduğu kanıtlanırsa** kesinleşir; aksi halde tek bir "incele" ipucu olarak sunulur.
- 🧠 **AI Hakemliği** — çıkarımsal adaylar rapordan önce AI tarafından değerlendirilir; çürütülenler Bulgular sekmesinden ve Burp Issues'tan gizlenir (yanlış-pozitif olarak saklanır). AI erişilemezse tarama sürer ama doğrulanmamış yüksek-önem iddiası düşürülür (fail-closed).
- 🚦 **WAF/FW farkında ("min istek, maks bulgu")** — tek global `SharedRateLimiter` istekleri dakika-tavanı + jitter ile hunileştirir; host-başına reaktif WAF devre-kesici (yanıtsızlık, takılma, 429/503 veya WAF blok sayfası; düz bir 403 sinyal sayılmaz).
- 🔑 **Gelişmiş login profilleri** — proxy geçmişinden yakala; karmaşık JSON login'lerde hangi gövde alanının `{user}`/`{pass}` olduğunu seçtiren eşleyiciler; gövde-taşımalı oturum otomatik yapılandırması; her tarama için **taze oturum** üretimi.
- 🤖 **Bulut veya yerel AI** — OpenAI-uyumlu uç nokta veya yerel model; preset'ler, model otomatik-keşfi, bağlantı testi.
- 🛰️ **Ambient Copilot** — proxy trafiğini pasif izler, endpoint'leri **LLM'siz** skorlar, canlı **Fırsatlar** akışı sunar; otonom arka-plan avcısı bütçeli çalışır.
- 🌍 **İki dilli arayüz (TR/EN)** ve 📦 **sır yönetimi** (env → `~/.appsechunter/secrets.json`; sırlar jar'a yalnızca `-PbundleSecrets=true` ile girer).
- 🧾 **Kanıt çıktısı** — IDOR/BOLA bulgularında yeniden-üretim paketi (Repeater / curl / HAR), CVSS vektörü + OWASP API/WSTG etiketi, SARIF 2.1.0 dışa aktarım; aracın kendi isteklerinde tanımlayıcı başlık (`X-AppSecHunter-Scan`).

---

## 🔬 Tespit Nasıl Çalışır

| Yaklaşım | Hız | Ne zaman |
|---|---|---|
| **Hızlı Aktif Tarama** (deterministik, opt-in) | hız sınırına bağlı | Modüller prob gönderir, deterministik sinyalle yargılar; AI çıkarımsal adayları rapordan önce değerlendirir |
| **Yetki Matrisi** | saniye–dakika | Rolleri otomatik keşfeder, her rol × endpoint kombinasyonunu test eder |
| **Senaryo BOLA/IDOR** | dakika (en çok 80 tekrar) | Geçmişten nesne haritası; her nesneyi diğer kimliklerle oynatır, farklı-hesap kanıtı varsa kesinleştirir |
| **Ajan-tabanlı BOLA** | uyarlanır, bütçeli | AI, sahiplik haritasıyla çok-adımlı çapraz-sahip senaryolarını sürer |
| **Ambient Copilot** (pasif) | anlık, LLM'siz | Trafiği izler, skorlar, siz çalışırken Fırsatlar sunar |

> **SQLi ve XSS bilinçli olarak KAPSANMAZ** — Burp bunları iyi yapıyor; AppSecHunter erişim-kontrol boşluğuna yoğunlaşır.

Deterministik modüller (opt-in katman): IDOR (A01, yalnız sayısal id), Access Control (A01), Misconfiguration (A05), SSRF/Open Redirect (A10), CAPTCHA bypass, Brute Force (A07), File Upload (A04/A05) ve bağımsız B-serisi modülleri (B01 hata zorlama, B02 TRACE/OPTIONS, B03 transport, B04 içerik keşfi, B05 param tahmini, B06 brute force).

---

## 🚀 Kurulum

**Gereksinimler:** Burp Suite (Community/Professional) · derleme için **JDK 8** (`tools.jar` gerekir, tek başına JRE yetmez) · AI için bulut API anahtarı **veya** yerel model sunucusu (`ollama serve`).

```bash
# JAVA_HOME gerçek bir JDK 8'i göstermeli (sistem JRE'si değil)
export JAVA_HOME=/Library/Java/JavaVirtualMachines/jdk1.8.0_241.jdk/Contents/Home
./gradlew clean jar
# Çıktı: build/libs/appsechunter-2.3.jar
```

**Burp'e yükleme:** Extensions → Installed → Add → Extension type: Java → jar'ı seçin.

**Kimlik bilgileri** (asla kaynağa gömülmez; çalışma anında çözülür): `1)` ortam değişkenleri (`APPSEC_API_KEY`, `APPSEC_GW_*`) → `2)` `~/.appsechunter/secrets.json` → `3)` jar içine gömülü `secrets.json` (yalnızca `./gradlew jar -PbundleSecrets=true` ile; normal derleme dosyayı dışarıda bırakır) → `4)` Settings → API alanı. Ayrıntı: `burp.SecretsProvider`.

**Gizli veri maskeleme** — bulut sağlayıcılarında (varsayılan açık) `Authorization`/`Cookie` değerleri, JWT'ler, API anahtarları, TCKN, TR IBAN ve kart numaraları istem makineden çıkmadan önce `[[REDACTED_JWT_1]]` gibi yer tutucularla değiştirilir ve modelin cevabında geri konur. Yerel LLM ve Enterprise Gateway çağrıları maskelenmez.

---

## 🎮 Kullanım

1. **Settings → API Configuration** — sağlayıcı seç:
   - **Hosted API (API anahtarı)**: **Preset** seç (OpenAI, Anthropic/Claude, Google Gemini, Azure OpenAI, OpenRouter, Mistral, DeepSeek, Groq, Together, xAI, LiteLLM, vLLM, Custom) → temel URL, istek biçimi ve anahtar başlığı otomatik ayarlanır; anahtarını yapıştır, modeli seç, **Test Connection**. **Buluta göndermeden önce gizli verileri maskele** varsayılan olarak açık.
   - **Local LLM**: preset seç (Ollama `:11434/v1`, LM Studio `:1234/v1`, llama.cpp `:8080/v1`, vLLM `:8000/v1`, LiteLLM `:4000/v1`), anahtar gerekmez.
   - **Enterprise Gateway** *(gelişmiş)*: OAuth token-exchange (ör. Keycloak) → iç LLM gateway'iniz. Gateway URL ve token URL panelden ya da `secrets.json`'dan girilir. Sunucu sertifikası doğrulanır: kurum içi CA kullanılıyorsa bu CA, Burp'ü çalıştıran Java'nın güven deposuna eklenmelidir.
2. Hedefi Burp proxy'si üzerinden **gezin** (site haritası/geçmişi ambient triyajı ve rol keşfini besler).
3. **Görev** sekmesinde hedefi ve kontrol modunu seç, ne istediğini yaz (önce bir isteğe sağ tıklayıp **Göreve ekle** de diyebilirsin). Tek tık kampanya için bir isteğe **sağ tık → AppSecHunter →**:
   - **Hepsini Tara — Tam Otomatik** *(önerilen)* — tek onay, sonra kampanya arka planda: oto yetki-matrisi ve AI-çatı parmak izi her zaman; AI yapılandırılmışsa AI site avı ve tek bir birleşik erişim-kontrol koşusu (tek-kimlik IDOR, çapraz-sahip BOLA, zincir BOLA, ajan geçişi).
   - **Tara — Sadece bu istek (hızlı)** — seçili istek için hızlı deterministik tarama + AI playbook.
   - **Add Session (rol ekle — opsiyonel)** · **Login isteği olarak kaydet**.
   - **Seçimi açıkla (AI)** · **Bu isteği keşfet (AI)** — Burp AI'daki Explainer/Explore gibi, hedefe istek göndermez. Yanıtta sağ tıkla da çalışır; Scanner bulgusunda **Bu bulguyu incele (AI)** çıkar. Cevap **Copilot** sekmesinde açılır, aynı konuda takip sorusu sorabilirsin. Çevredeki istek/yanıttaki kimlik bilgileri gizlenir; seçtiğin JWT yerelde çözülür.
   - **AI ajan kontrolü** (Ayarlar): **Manuel** her isteği sorar, **Akıllı** *(varsayılan)* okumaları gönderir ve durumu değiştirebilecek her isteği sorar, **Otonom** izin verilen her isteği gönderir. Araç başına onay (modu izle, her zaman sor, sormadan gönder, kapalı) ve efor seviyesi (adım bütçesinin yarısı, kendisi, iki katı) seçilebilir. Onay penceresinde ham isteği görüp **Gönder**, **Bu çalışmada hepsini gönder**, **Reddet** veya **Çalışmayı durdur** dersin. Başlattığın ajan çalışmalarının istekleri yorum ve mavi vurguyla Site map'e eklenir. Arka plan avcısı soru sormaz; onay gerektiren isteği göndermez.
   - **Ajan becerileri**: erişim kontrolü/IDOR, BOLA, iş mantığı, JWT, mass assignment ve çok adımlı zincirlere ek olarak **SSRF** (Burp Pro'da Collaborator ile), **GraphQL**, **OAuth/OpenID**, **dosya yükleme** ve **race condition** (aynı anda en fazla 10 kopya gönderen `send_burst`) becerileri var. Her beceri yalnızca uygun isteklerde çalışır. **Ayarlar → Ajan becerileri** bölümünden kendi `.md` becerilerini bir klasörden yükleyebilir, **Örnek beceri oluştur** ile şablon alabilirsin. Biçim: [docs/skills.md](docs/skills.md).
4. Bulgular **Bulgular** sekmesinde ve Burp **Issues**'ta. Tam taramada hedefi listeden seçebilir ya da adresini yazabilirsin. Tam tarama, diğer taramalar, **Yetki Matrisi** ve **Copilot** artık **Gelişmiş** sekmesinin altında.

---

## 🔧 Yapılandırma

- **AI Sağlayıcı:** Hosted API (`hosted`) · Local LLM (`local`) · Enterprise Gateway (`gateway`).
- **Detection Engine:** hızlı model, max token, rate-limit (`maxRequestsPerMinute` vars. 100, `maxRequestsPerSecond` vars. 3, paralel prob 2, ajan eşzamanlılık 2), max endpoint (vars. 40). **Varsayılan AI-odaklı**: deterministik modül yağmuru ve dizin brute-force KAPALI; erişim-kontrol katmanı her zaman çalışır.
- **Yetki Matrisi:** ayrı bir ayar bölümü yoktur; roller otomatik keşfedilir, login profilleri **Yetki Matrisi** sekmesinden yönetilir, durum-değiştiren tekrarlar tarama başına test-ortamı onayına bağlıdır.

---

## 🔐 Güvenlik ve Gizlilik
- **Yerel modelle** AI çağrıları yalnızca yapılandırdığınız yerel uç noktaya gider.
- Hosted sağlayıcıda istemler hedefin istek/yanıt parçalarını içerir; Copilot, PoC ve iş-akışı istemlerinden kimlik bilgileri ayıklanır, ajanınki dahil diğer istemlerde sırları **buluta göndermeden önce maskele** ayarı yer tutucuyla değiştirir. Yerel model ve Enterprise Gateway çağrıları maskelenmez.
- Görev konuşmaları `~/.appsechunter/tasks` altında şifreli saklanır (anahtar macOS Anahtar Zinciri'nde), 90 gün kullanılmazsa silinir.
- Sonuçlar yerelde (SQLite) saklanır; API anahtarları ve login profilleri Burp tercihlerinde düz metin tutulur.
- Aktif taramayı yalnızca **yetkili hedeflerde** çalıştırın.

---

## 📜 Lisans
MIT Lisansı — © Zahid Eroğlu. Bkz. [LICENSE](LICENSE).

## 👨‍💻 Yazar
**Zahid Eroğlu**

---

<div align="center">

**Zahid Eroğlu tarafından ❤️ ile yapıldı** — işinize yaradıysa bir ⭐ bırakın

</div>
