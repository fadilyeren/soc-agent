"""Ajanın kullanabildiği araçlar.

Her aracın iki parçası var:
1. TANIM: Modele "böyle bir araç var, şu girdileri alır" diye anlatan açıklama.
   Biçimi Anthropic API'nin araç (tool) tanımıyla aynı; gerçek modele geçince
   bu liste olduğu gibi gönderilecek.
2. FONKSİYON: Model aracı isteyince bizim kodumuzun gerçekten çalıştırdığı Python kodu.
"""

from splunk_baglanti import splunk_ara

# Ajan yalnızca okuyabilmeli. Bu SPL komutları veri yazar, siler veya dışarı
# gönderir; sorguda geçerlerse arama hiç çalıştırılmaz.
# (Faz 5'te bu liste izin listesine dönüştürülüp test edilecek.)
YASAK_KOMUTLAR = [
    "delete", "collect", "outputlookup", "outputcsv", "sendemail",
    "sendalert", "script", "run", "rest", "tscollect", "mcollect", "meventcollect",
]

# Modele geri gönderilen en fazla satır sayısı (maliyet ve bağlam sınırı için).
EN_FAZLA_SATIR = 20

ARAC_TANIMLARI = [
    {
        "name": "splunk_ara",
        "description": (
            "Splunk'ta salt-okuma bir SPL sorgusu çalıştırır ve en fazla "
            f"{EN_FAZLA_SATIR} sonuç satırı döner. Index'ler: sysmon (Sysmon olayları), "
            "wineventlog (Windows Security, PowerShell, Defender günlükleri)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "spl": {"type": "string", "description": "Çalıştırılacak SPL sorgusu"},
                "baslangic": {
                    "type": "string",
                    "description": "Zaman aralığının başı, ör. -24h veya -15m. Varsayılan -24h.",
                },
            },
            "required": ["spl"],
        },
    },
]


def spl_guvenli_mi(spl):
    """SPL'de yasaklı bir komut var mı? Varsa (False, komut), yoksa (True, None) döner."""
    # Sorguyu "|" işaretlerinden parçalara ayırıp her parçanın ilk kelimesine bakıyoruz.
    # Ör. "index=x | delete" -> ["index=x ", " delete"] -> ikinci parçanın komutu "delete".
    for parca in spl.split("|"):
        kelimeler = parca.strip().split()
        if kelimeler and kelimeler[0].lower() in YASAK_KOMUTLAR:
            return False, kelimeler[0]
    return True, None


def arac_splunk_ara(girdi):
    """splunk_ara aracı: güvenlik kontrolünden geçirip sorguyu çalıştırır."""
    spl = girdi["spl"]
    guvenli, komut = spl_guvenli_mi(spl)
    if not guvenli:
        return {"hata": f"Bu SPL komutuna izin yok: {komut}. Ajan yalnızca okuyabilir."}

    sonuclar = splunk_ara(spl, baslangic=girdi.get("baslangic", "-24h"))
    return {
        "toplam_sonuc": len(sonuclar),
        "satirlar": sonuclar[:EN_FAZLA_SATIR],
    }


# Araç adından fonksiyona giden sözlük: model "splunk_ara" deyince hangi
# fonksiyonun çalışacağını buradan buluyoruz.
ARAC_FONKSIYONLARI = {
    "splunk_ara": arac_splunk_ara,
}


def araci_calistir(ad, girdi):
    """Model hangi aracı istediyse onu çalıştırır; hata olursa hatayı metin olarak döner."""
    if ad not in ARAC_FONKSIYONLARI:
        return {"hata": f"Böyle bir araç yok: {ad}"}
    try:
        return ARAC_FONKSIYONLARI[ad](girdi)
    except Exception as hata:
        # Splunk hatası gibi durumlarda program çökmesin; model hatayı görüp
        # başka bir sorgu deneyebilsin.
        return {"hata": str(hata)}
