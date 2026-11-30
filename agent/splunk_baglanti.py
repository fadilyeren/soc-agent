"""Splunk'a bağlanan ilk betik.

Ne yapar:
1. Splunk'a ajanın kendi kullanıcısıyla (soc_agent) bağlanır.
2. Splunk'taki uyarı tanımlarını (bizim 5 tespitimiz) listeler.
3. Her uyarının SPL'ini son 24 saat için kendisi çalıştırır ve kaç sonuç bulduğunu yazar.

Ajan uyarıları Splunk'ın "Triggered Alerts" listesinden okumaz; tespit aramalarını
REST API ile kendisi çalıştırır (yoklama). Triggered Alerts kayıtları uyarıyı kuran
admin kullanıcısına özeldir, salt-okuma kullanıcısı onları göremez.

Çalıştırma (proje klasöründen):
    .venv\\Scripts\\python.exe agent\\splunk_baglanti.py
"""

import os

import requests
import urllib3
from dotenv import load_dotenv

# .env dosyasındaki satırları ortam değişkeni olarak yükler.
# Böylece parola kodun içine yazılmaz, os.getenv ile okunur.
load_dotenv()

SPLUNK_HOST = os.getenv("SPLUNK_HOST", "localhost")
SPLUNK_PORT = os.getenv("SPLUNK_PORT", "8089")
SPLUNK_USERNAME = os.getenv("SPLUNK_USERNAME")
SPLUNK_PASSWORD = os.getenv("SPLUNK_PASSWORD")

# Splunk'ın REST API adresi, ör. https://localhost:8089
TEMEL_ADRES = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}"

# Splunk 8089 portunda kendi imzaladığı bir sertifika kullanıyor; Python buna
# güvenmez. Lab'da (yalnızca kendi bilgisayarımızda) doğrulamayı kapatıyoruz
# ve bunun için çıkan uyarıyı gizliyoruz. Gerçek bir ortamda yapılmaz.
SERTIFIKA_DOGRULA = False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Splunk önem derecelerini sayı olarak tutar.
ONEM_ADLARI = {"1": "debug", "2": "info", "3": "medium", "4": "high", "5": "critical"}


def splunk_get(yol):
    """Splunk REST API'ye GET isteği atar ve cevabı sözlük (dict) olarak döner."""
    cevap = requests.get(
        TEMEL_ADRES + yol,
        auth=(SPLUNK_USERNAME, SPLUNK_PASSWORD),  # kullanıcı adı + parola
        params={"output_mode": "json", "count": 0},  # JSON iste, sınır koyma
        verify=SERTIFIKA_DOGRULA,
        timeout=30,  # 30 saniyede cevap gelmezse vazgeç
    )
    # Cevap kodu 200 değilse (ör. 401 = parola yanlış) burada hata fırlatır.
    cevap.raise_for_status()
    return cevap.json()


def kim_olarak_baglandim():
    """Bağlantıyı test eder: Splunk'a hangi kullanıcıyla ve hangi rollerle girdik?"""
    veri = splunk_get("/services/authentication/current-context")
    bilgi = veri["entry"][0]["content"]
    print(f"Bağlandı: kullanıcı={bilgi['username']}, roller={bilgi['roles']}")


def uyari_tanimlari():
    """Search & Reporting uygulamasındaki zamanlanmış uyarıları liste olarak döner."""
    veri = splunk_get("/servicesNS/-/search/saved/searches")
    uyarilar = []
    for kayit in veri["entry"]:
        icerik = kayit["content"]
        # Raporlar da aynı listede gelir. Uyarıları zamanlanmış olmalarından ve
        # tetikleme koşullarının "always" (her zaman) olmamasından ayırıyoruz.
        if icerik.get("is_scheduled") and icerik.get("alert_type") != "always":
            uyarilar.append(
                {
                    "ad": kayit["name"],
                    "spl": icerik["search"],
                    "onem": ONEM_ADLARI.get(str(icerik.get("alert.severity")), "?"),
                }
            )
    return uyarilar


def splunk_ara(spl, baslangic="-24h", bitis="now"):
    """Bir SPL sorgusunu çalıştırır ve sonuçları liste olarak döner.

    "oneshot" modu: Splunk aramayı bitirip sonuçları tek seferde geri gönderir.
    """
    # REST API'de SPL "search" komutuyla başlamalı; "|" ile başlıyorsa gerek yok.
    if not spl.strip().startswith("|"):
        spl = "search " + spl
    cevap = requests.post(
        TEMEL_ADRES + "/services/search/jobs",
        auth=(SPLUNK_USERNAME, SPLUNK_PASSWORD),
        data={
            "search": spl,
            "earliest_time": baslangic,
            "latest_time": bitis,
            "exec_mode": "oneshot",
            "output_mode": "json",
            "count": 100,  # en fazla 100 sonuç; ajanı büyük çıktılarla boğmamak için
        },
        verify=SERTIFIKA_DOGRULA,
        timeout=120,
    )
    cevap.raise_for_status()
    return cevap.json().get("results", [])


if __name__ == "__main__":
    # Bu blok yalnızca dosya doğrudan çalıştırılınca çalışır,
    # başka bir dosya bu dosyayı içe aktarırsa (import) çalışmaz.
    if not SPLUNK_USERNAME or not SPLUNK_PASSWORD:
        print("Hata: .env dosyasında SPLUNK_USERNAME ve SPLUNK_PASSWORD dolu olmalı.")
        raise SystemExit(1)

    kim_olarak_baglandim()

    uyarilar = uyari_tanimlari()
    print(f"\nUyarı tanımı sayısı: {len(uyarilar)}")
    for uyari in uyarilar:
        sonuclar = splunk_ara(uyari["spl"])
        print(f"- [{uyari['onem']}] {uyari['ad']}: son 24 saatte {len(sonuclar)} sonuç")
