"""Ajanın kullanabildiği araçlar.

Her aracın iki parçası var:
1. TANIM: Modele "böyle bir araç var, şu girdileri alır" diye anlatan açıklama.
   Biçimi Anthropic API'nin araç (tool) tanımıyla aynı; gerçek modele geçince
   bu liste olduğu gibi gönderilecek.
2. FONKSİYON: Model aracı isteyince bizim kodumuzun gerçekten çalıştırdığı Python kodu.
"""

import json
import re
from pathlib import Path

from ip_itibari import ip_itibari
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
    {
        "name": "surec_agaci",
        "description": (
            "Sysmon süreç oluşturma olaylarından (EventID 1) bir sürecin atalarını "
            "(onu başlatan süreçler, en fazla 5 kuşak) ve onun başlattığı alt süreçleri "
            "(en fazla 20) çıkarır. Süreç ya process_guid ile ya da host + process_id ile verilir; "
            "mümkünse process_guid kullan (process_id'ler zamanla yeniden kullanılır)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "process_guid": {
                    "type": "string",
                    "description": "Sysmon ProcessGuid, ör. {84af0d0e-c6de-6b06-8502-000000001800}",
                },
                "host": {"type": "string", "description": "Makine adı, ör. windows10"},
                "process_id": {"type": "integer", "description": "Süreç numarası (PID)"},
            },
        },
    },
    {
        "name": "ip_itibari",
        "description": (
            "Bir IP adresinin itibarını AbuseIPDB ve VirusTotal'dan getirir (24 saat önbellekli). "
            "Özel/iç ağ IP'leri (ör. 192.168.x.x) dışarıya sorulmaz."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"ip": {"type": "string", "description": "IPv4 veya IPv6 adresi"}},
            "required": ["ip"],
        },
    },
    {
        "name": "mitre_bul",
        "description": (
            "MITRE ATT&CK Enterprise tekniğini ID'siyle arar (resmi veri, v20.1, çevrimdışı) ve "
            "adını, taktiklerini, platformlarını ve kısa açıklamasını döner. Hükümdeki MITRE "
            "eşlemesini ezberden değil bu araçla doğrula."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "teknik_id": {"type": "string", "description": "Teknik ID'si, ör. T1059 veya T1059.001"}
            },
            "required": ["teknik_id"],
        },
    },
]

# MITRE teknikleri: agent/mitre_hazirla.py'nin ürettiği küçük dosya, program açılırken bir kez okunur.
MITRE_TEKNIKLERI = json.loads(
    (Path(__file__).parent / "mitre_teknikleri.json").read_text(encoding="utf-8")
)
TEKNIK_ID_KALIBI = re.compile(r"^T\d{4}(\.\d{3})?$")  # T + 4 rakam, isteğe bağlı .3 rakam

# Sysmon süreç olaylarından istediğimiz alanlar (hepsi Sysmon eklentisinin çıkardığı alanlar).
SUREC_ALANLARI = "_time, host, process_guid, parent_process_guid, process_id, Image, CommandLine, User"
EN_FAZLA_KUSAK = 5
EN_FAZLA_COCUK = 20

# Model'in verdiği değerler SPL'in içine yazılacak. Saldırgan logla modeli kandırıp
# SPL'e komut sokturmasın diye her değerin biçimini kesin kurallarla kontrol ediyoruz.
GUID_KALIBI = re.compile(r"^\{[0-9a-fA-F-]{36}\}$")  # {8-4-4-4-12 onaltılık}
HOST_KALIBI = re.compile(r"^[A-Za-z0-9._-]{1,64}$")  # harf, rakam, nokta, tire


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


def surec_olaylari(filtre, adet):
    """Verilen filtreyle Sysmon süreç oluşturma olaylarını (en yeniden eskiye) getirir."""
    spl = f"index=sysmon EventID=1 {filtre} | head {adet} | table {SUREC_ALANLARI}"
    return splunk_ara(spl, baslangic="-7d")


def arac_surec_agaci(girdi):
    """surec_agaci aracı: bir sürecin atalarını ve alt süreçlerini döner."""
    guid = girdi.get("process_guid")
    if guid:
        if not GUID_KALIBI.match(guid):
            return {"hata": "process_guid biçimi geçersiz; ör. {84af0d0e-c6de-6b06-8502-000000001800}"}
        bulunan = surec_olaylari(f'process_guid="{guid}"', 1)
    else:
        host = girdi.get("host", "")
        pid = girdi.get("process_id")
        # isinstance: değerin türünü kontrol eder (burada tam sayı mı?).
        if not HOST_KALIBI.match(host) or not isinstance(pid, int):
            return {"hata": "process_guid ya da geçerli bir host + process_id (tam sayı) gerekli."}
        bulunan = surec_olaylari(f'host="{host}" process_id={pid}', 1)

    if not bulunan:
        return {"hata": "Son 7 günde bu süreç için Sysmon EventID 1 olayı bulunamadı."}
    surec = bulunan[0]

    # Atalar: ebeveynin ebeveynini adım adım takip ediyoruz (her adım bir Splunk araması).
    atalar = []
    ebeveyn_guid = surec.get("parent_process_guid")
    while ebeveyn_guid and len(atalar) < EN_FAZLA_KUSAK:
        if not GUID_KALIBI.match(ebeveyn_guid):
            break
        ebeveyn = surec_olaylari(f'process_guid="{ebeveyn_guid}"', 1)
        if not ebeveyn:
            # Ebeveyn, Sysmon kurulmadan veya log toplanmadan önce başlamış olabilir.
            atalar.append({"not": f"{ebeveyn_guid} için olay yok (zinciri burada bitiyor)"})
            break
        atalar.append(ebeveyn[0])
        ebeveyn_guid = ebeveyn[0].get("parent_process_guid")

    cocuklar = surec_olaylari(f'parent_process_guid="{surec["process_guid"]}"', EN_FAZLA_COCUK)

    return {"surec": surec, "atalar": atalar, "cocuklar": cocuklar}


def arac_mitre_bul(girdi):
    """mitre_bul aracı: teknik ID'sinden MITRE ATT&CK bilgisini döner."""
    teknik_id = girdi["teknik_id"].strip().upper()  # " t1059.001 " -> "T1059.001"
    if not TEKNIK_ID_KALIBI.match(teknik_id):
        return {"hata": "Teknik ID biçimi T1234 veya T1234.001 olmalı."}
    teknik = MITRE_TEKNIKLERI.get(teknik_id)
    if not teknik:
        return {"hata": f"{teknik_id} MITRE ATT&CK Enterprise'da yok (veya kullanımdan kaldırılmış)."}

    sonuc = {"teknik_id": teknik_id, **teknik}
    if "." in teknik_id:
        # Alt teknikse (T1059.001), üst tekniğin (T1059) adını da ekleyelim.
        ust_id = teknik_id.split(".")[0]
        sonuc["ust_teknik"] = f"{ust_id} {MITRE_TEKNIKLERI.get(ust_id, {}).get('ad', '?')}"
    return sonuc


# Araç adından fonksiyona giden sözlük: model "splunk_ara" deyince hangi
# fonksiyonun çalışacağını buradan buluyoruz.
ARAC_FONKSIYONLARI = {
    "splunk_ara": arac_splunk_ara,
    "surec_agaci": arac_surec_agaci,
    "ip_itibari": lambda girdi: ip_itibari(girdi["ip"]),
    "mitre_bul": arac_mitre_bul,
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
