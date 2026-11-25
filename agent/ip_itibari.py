"""IP itibarı: Bir IP adresinin kötü niyetli olarak bilinip bilinmediğini
AbuseIPDB ve VirusTotal'a sorar.

- Özel (iç ağ) IP'ler dışarıya hiç sorulmaz: servisler onları tanımaz, üstelik
  iç ağ adresimizi üçüncü taraflara göndermiş oluruz.
- Sonuçlar 24 saat önbellekte (data/ip_onbellek.json) tutulur: ücretsiz
  anahtarların günlük ve dakikalık sınırları var, aynı IP'yi tekrar sormayız.

Tek başına denemek için (proje klasöründen):
    .venv\\Scripts\\python.exe agent\\ip_itibari.py 8.8.8.8
"""

import ipaddress
import json
import os
import sys
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

ONBELLEK_DOSYASI = Path(__file__).parent.parent / "data" / "ip_onbellek.json"
ONBELLEK_SURESI = 24 * 60 * 60  # saniye cinsinden 24 saat


def onbellegi_oku():
    """Önbellek dosyasını sözlük olarak okur; dosya yoksa boş sözlük döner."""
    if ONBELLEK_DOSYASI.exists():
        return json.loads(ONBELLEK_DOSYASI.read_text(encoding="utf-8"))
    return {}


def onbellege_yaz(onbellek):
    ONBELLEK_DOSYASI.parent.mkdir(exist_ok=True)
    ONBELLEK_DOSYASI.write_text(json.dumps(onbellek, ensure_ascii=False, indent=2), encoding="utf-8")


def abuseipdb_sor(ip):
    """AbuseIPDB: topluluğun bu IP hakkında yaptığı kötüye kullanım bildirimleri."""
    if not ABUSEIPDB_API_KEY:
        return {"atlandi": "ABUSEIPDB_API_KEY .env dosyasında yok"}
    cevap = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=15,
    )
    cevap.raise_for_status()
    veri = cevap.json()["data"]
    # Cevaptaki onlarca alandan yalnızca analiste gereken birkaçını alıyoruz.
    return {
        "kotuye_kullanim_puani": veri.get("abuseConfidenceScore"),  # 0-100
        "bildirim_sayisi": veri.get("totalReports"),
        "son_bildirim": veri.get("lastReportedAt"),
        "ulke": veri.get("countryCode"),
        "isp": veri.get("isp"),
        "kullanim_turu": veri.get("usageType"),
        "tor_cikisi": veri.get("isTor"),
    }


def virustotal_sor(ip):
    """VirusTotal: onlarca güvenlik firmasının bu IP için verdiği kararlar."""
    if not VIRUSTOTAL_API_KEY:
        return {"atlandi": "VIRUSTOTAL_API_KEY .env dosyasında yok"}
    cevap = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": VIRUSTOTAL_API_KEY},
        timeout=15,
    )
    cevap.raise_for_status()
    ozellikler = cevap.json()["data"]["attributes"]
    istatistik = ozellikler.get("last_analysis_stats", {})
    return {
        "kotu_diyen_motor": istatistik.get("malicious"),
        "supheli_diyen_motor": istatistik.get("suspicious"),
        "zararsiz_diyen_motor": istatistik.get("harmless"),
        "as_sahibi": ozellikler.get("as_owner"),
        "ulke": ozellikler.get("country"),
    }


def ip_itibari(ip_metni):
    """Bir IP'nin itibarını döner (önce önbelleğe bakar)."""
    # ipaddress modülü metnin gerçekten geçerli bir IP olup olmadığını kontrol eder.
    # Geçersizse ValueError fırlatır.
    try:
        ip = ipaddress.ip_address(ip_metni.strip())
    except ValueError:
        return {"hata": f"Geçerli bir IP adresi değil: {ip_metni}"}

    if not ip.is_global:
        # 192.168.x.x, 10.x.x.x, 127.0.0.1 gibi adresler internette yer almaz.
        return {
            "ip": str(ip),
            "ozel_ip": True,
            "not": "Özel/iç ağ adresi; itibar servislerine sorulmadı. Bağlam için Splunk'ta bu IP'nin geçmişine bak.",
        }

    onbellek = onbellegi_oku()
    kayit = onbellek.get(str(ip))
    if kayit and time.time() - kayit["zaman"] < ONBELLEK_SURESI:
        return {**kayit["sonuc"], "onbellekten": True}

    sonuc = {"ip": str(ip), "ozel_ip": False}
    # Bir servis hata verirse diğerinin sonucu yine kullanılabilsin diye ayrı ayrı deniyoruz.
    for ad, fonksiyon in [("abuseipdb", abuseipdb_sor), ("virustotal", virustotal_sor)]:
        try:
            sonuc[ad] = fonksiyon(str(ip))
        except requests.RequestException as hata:
            sonuc[ad] = {"hata": str(hata)}

    # Yalnızca en az bir servisten gerçek cevap geldiyse önbelleğe yaz.
    if any("hata" not in sonuc[ad] and "atlandi" not in sonuc[ad] for ad in ["abuseipdb", "virustotal"]):
        onbellek[str(ip)] = {"zaman": time.time(), "sonuc": sonuc}
        onbellege_yaz(onbellek)
    return sonuc


if __name__ == "__main__":
    # sys.argv: komut satırında betik adından sonra yazılanlar. Ör. "... ip_itibari.py 8.8.8.8"
    ip_listesi = sys.argv[1:] or ["8.8.8.8"]
    for ip in ip_listesi:
        print(json.dumps(ip_itibari(ip), ensure_ascii=False, indent=2))
