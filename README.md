# SOC Agent: Splunk Uyarılarını Araştıran Yapay Zekâ Ajanı

> **EN:** An LLM agent that triages Splunk security alerts like a Tier-1 SOC analyst. It runs read-only SPL queries, builds Sysmon process trees, checks IP reputation and maps findings to MITRE ATT&CK, then returns an evidence-backed verdict. Every step is written to an audit log. Built on a home lab (Windows 10 + Sysmon + Universal Forwarder → Splunk Enterprise, Kali as attacker).

Splunk'ta bir tespit kuralı tetiklendiğinde ajan uyarıyı bir insan analist gibi kendisi araştırır ve sonunda **kanıtlarıyla birlikte bir hüküm** verir:

- `gercek_tehdit`
- `zararsiz_ama_dogru_tespit`
- `yanlis_alarm`
- `insana_yukselt`

Emin değilse kapatmaz, insana yükseltir. Gerçek bir saldırıyı kaçırmak yanlış alarmdan pahalıdır.

## Mimari

```text
[Kali VM] --saldırı--> [Windows 10 VM: Sysmon + Universal Forwarder]
                                   │
                                   ▼
                       [Host: Splunk Enterprise]
                        5 tespit kuralı (zamanlanmış uyarı)
                                   │ REST API (salt okuma kullanıcısı)
                                   ▼
                        [Python ajanı: agent/ajan.py]
                         1. Uyarıları ve sonuçlarını al
                         2. Araştırma döngüsü (LLM + araçlar, en fazla 6 tur)
                         3. JSON hüküm + doğrulama
                         4. Denetim kaydı (SQLite)
```

## Ajanın araçları

| Araç | Ne yapar |
|---|---|
| `splunk_ara` | SPL sorgusu çalıştırır, en fazla 20 satır döner |
| `surec_agaci` | Sysmon EventID 1'den bir sürecin atalarını ve alt süreçlerini çıkarır |
| `ip_itibari` | VirusTotal'dan IP itibarı (24 saat önbellekli; iç ağ IP'leri dışarı sorulmaz) |
| `mitre_bul` | MITRE ATT&CK teknik bilgisi (yerel ATT&CK v20.1 verisi, çevrimdışı) |

## Ajanın kendi güvenliği

LLM'e araç vermek yeni bir saldırı yüzeyi açar. Bu yüzden:

- **Salt okuma:** Ajan Splunk'a yalnızca `user` rolüne sahip ayrı bir hesapla (`soc_agent`) bağlanır. Admin hesabı kullanılmaz.
- **SPL engel listesi:** Veri yazan, silen ya da dışarı gönderen komutlar (`delete`, `collect`, `outputlookup`, `sendemail`, `script`, `rest` …) sorguda geçerse arama hiç çalıştırılmaz.
- **Sınırlar:** En fazla 6 tur, araç başına en fazla 20 satır. Sonsuz döngüye ve aşırı maliyete karşı.
- **Hüküm doğrulama:** Model geçersiz JSON ya da eksik alanlı bir hüküm üretirse sonuç sessizce kabul edilmez, insana yükseltilir.
- **Denetim kaydı:** Modelin her mesajı, her araç isteği ve sonucu SQLite'a yazılır. Hükmün nasıl verildiği sonradan izlenebilir.
- **Müdahale yok:** Ajan şu an yalnızca öneride bulunur. Müdahale (ör. IP engelleme) ileride yalnızca insan onayıyla yapılacak.

## Modeller

Ajan döngüsü modelden bağımsızdır (`agent/modeller.py`):

- `sahte`: Ücretsiz, internetsiz test modeli. Döngünün çalıştığını göstermek için.
- `gemini`: Google Gemini (ücretsiz katman). Mesaj ve araç tanımları Anthropic biçiminde tutulur, `GeminiModel` bunları Gemini'ye çevirir. Model yoğunsa sıradaki modele geçer.

## Sonuçlar (lab, 2026-11-30)

Ajan, lab'daki 5 tespit kuralının uyarıları üzerinde `gemini-3.6-flash` ile çalıştırıldı. Uyarıların hepsi Atomic Red Team ve netexec ile simüle edilmiş gerçek saldırı teknikleri. Ajana bunun bir lab testi olduğu söylenmedi, bu yüzden beklenen hüküm her biri için `gercek_tehdit`.

| Uyarı | Ajanın hükmü | Güven | Araç çağrısı | Bulduğu ATT&CK | Doğru mu? |
|---|---|---|---|---|---|
| Encoded PowerShell | `gercek_tehdit` | 0.95 | 3 (`splunk_ara` ×2, `surec_agaci`) | T1059.001 | ✅ |
| Keşif komutları (recon) | `gercek_tehdit` | 1.0 | 3 (`splunk_ara` ×3) | T1087.001, T1033, T1069.001, T1136.001 | ✅ |
| Run anahtarı ile kalıcılık | `zararsiz_ama_dogru_tespit` | 0.95 | 2 (`splunk_ara`, `mitre_bul`) | T1547.001 | ❌ |
| Administrators grubuna ekleme | `gercek_tehdit` | 0.95 | 2 (`splunk_ara` ×2) | T1136.001, T1098.002 | ✅ |
| SMB brute force | `gercek_tehdit` | 0.9 | 2 (`splunk_ara`, `mitre_bul`) | T1110.001 | ✅ |

**5 uyarıdan 4'ünde doğru hüküm.** Bu küçük bir ilk deneme, istatistiksel bir değerlendirme değil (bkz. Sıradaki adımlar).

**Kaçırılan uyarı:** Run anahtarı uyarısında ajan, komut satırında `Atomic Red Team` yazdığını görüp etkinliği "bilinen bir test aracı" sayarak zararsız buldu. Oysa süreç ve dosya adları saldırganın kontrolündedir. Gerçek bir saldırgan da aracına böyle bir ad verebilir. Bu, log içeriğinin modelin kararını yönlendirebildiğini gösteren, prompt injection'a yakın bir zayıflık. Sıradaki adım: Talimata "yetkili test olduğu ancak harici bir kaynakla (ör. değişiklik kaydı) doğrulanabilir" kuralını eklemek ve bunu test senaryolarıyla ölçmek.

### İlk gerçek model denemelerinde bulunan ve düzeltilen sorunlar

Sahte modelle çalışan döngü, gerçek modele geçince şu sorunları ortaya çıkardı:

1. **Zaman aralığı:** Olaylar 5 gün önceydi, ama model aramalarında varsayılan son 24 saate bakıyordu ve 0 sonuç alıyordu. Artık ilk mesajda uyarının zaman aralığı veriliyor.
2. **Hüküm biçimi:** Talimatta hükmün alabileceği değerler yazmıyordu. Model "Yüksek" gibi serbest değerler yazdı ve doğrulama hükmü reddetti. Artık JSON şeması ve hüküm anlamları talimatta açıkça yazıyor.
3. **Tur sınırı:** Bir uyarıda model 6 turu MITRE aramalarıyla doldurdu ve hüküm vermedi. Artık son turdan önce "araç isteme, hükmünü yaz" uyarısı gönderiliyor.
4. **Boş cevap ve yoğunluk:** Ücretsiz katman sık sık 503/429 hatası ve bazen boş cevap döndü. Artık sıradaki modele geçiliyor, boş cevapta soru yeniden soruluyor.

## Çalıştırma

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy .env.example .env        # Splunk kullanıcısı, GEMINI_API_KEY, VIRUSTOTAL_API_KEY
cd agent
..\.venv\Scripts\python.exe ajan.py liste --zaman -7d
..\.venv\Scripts\python.exe ajan.py arastir --uyari "Encoded PowerShell" --zaman -7d --model gemini
..\.venv\Scripts\python.exe ajan.py gecmis
```

## Klasörler

| Klasör | İçerik |
|---|---|
| `agent/` | Ajan döngüsü, araçlar, modeller, Splunk bağlantısı, denetim kaydı |
| `detections/` | 5 tespit kuralı: SPL, ATT&CK eşlemesi, saldırı adımları, false positive analizi |
| `lab/` | Sysmon yapılandırması, Universal Forwarder uygulaması, Windows VM betikleri |

Lab'ın kurulumu ve saldırı senaryoları ayrı bir projede belgelendi: [SOC Home Lab](https://fadilyeren.github.io/soc-home-lab/)

## Sıradaki adımlar

- 40-50 etiketli senaryoyla değerlendirme (lab + Splunk BOTS v1/v2): doğruluk, kaçırılan saldırı oranı, süre
- Prompt injection testleri (log alanlarına gömülü talimatlar)
- Hükümleri HEC ile Splunk'a yazma ve Splunk paneli
- Streamlit arayüzü: canlı araştırma adımları ve insan onaylı müdahale
