"""Ajan döngüsü: bir uyarıyı alır, modelle araçlar arasında gidip gelerek araştırır
ve sonunda kanıtlı bir JSON hüküm üretir.

Çalıştırma (proje klasöründen):
    .venv\\Scripts\\python.exe agent\\ajan.py liste
    .venv\\Scripts\\python.exe agent\\ajan.py arastir --uyari "Encoded PowerShell"
    .venv\\Scripts\\python.exe agent\\ajan.py gecmis
    .venv\\Scripts\\python.exe agent\\ajan.py -h        (yardım)
"""

import argparse
import json
import re

import denetim
from araclar import ARAC_TANIMLARI, araci_calistir
from modeller import GeminiModel, SahteModel
from splunk_baglanti import splunk_ara, uyari_tanimlari

# Model en fazla bu kadar tur araç isteyebilir; sonsuz döngüye ve boşa
# para harcamaya karşı emniyet kemeri.
EN_FAZLA_TUR = 6

# Hükümde bulunması zorunlu alanlar (yol-haritasi.md, "Hüküm formatı").
ZORUNLU_ALANLAR = ["hukum", "guven", "onem", "ozet", "kanitlar"]
GECERLI_HUKUMLER = ["gercek_tehdit", "zararsiz_ama_dogru_tespit", "yanlis_alarm", "insana_yukselt"]

SISTEM_TALIMATI = """Sen Tier-1 SOC analistisin. Sana Splunk'tan gelen bir güvenlik uyarısı verilecek.
Araçları kullanarak uyarıyı araştır. Kanıtı olmayan iddiada bulunma.
Emin değilsen "insana_yukselt" de; gerçek bir saldırıyı kaçırmak yanlış alarmdan pahalıdır.

Bitirdiğinde başka hiçbir metin eklemeden yalnızca şu biçimde bir JSON yaz:
{
  "hukum": "gercek_tehdit" | "zararsiz_ama_dogru_tespit" | "yanlis_alarm" | "insana_yukselt",
  "guven": 0 ile 1 arasında bir sayı (ör. 0.85),
  "onem": "kritik" | "yuksek" | "orta" | "dusuk",
  "ozet": "2-3 cümle",
  "kanitlar": ["her madde hangi araç sonucuna dayandığını söylesin"],
  "mitre": ["T1059.001 - kısa gerekçe"],
  "onerilen_aksiyonlar": ["..."],
  "acik_sorular": ["..."]
}
"hukum" ve "onem" alanlarına yukarıdaki değerlerden birini tam olarak bu yazımla koy.
Hüküm anlamları: gercek_tehdit = kötü niyetli etkinlik; zararsiz_ama_dogru_tespit = kural doğru
çalıştı ama etkinliğin meşru olduğu kanıtlandı (ör. bilinen yönetici işi); yanlis_alarm = kural
yanlış şeyi yakaladı; insana_yukselt = kanıt yetersiz ya da çelişkili."""


def uyariyi_arastir(uyari, uyari_sonuclari, model, zaman="-24h"):
    """Tek bir uyarıyı araştırır, her adımı denetim kaydına yazar ve hükmü (dict) döner."""
    arastirma_id = denetim.arastirma_baslat(uyari["ad"], model.ad)
    hukum = _arastir(arastirma_id, uyari, uyari_sonuclari, model, zaman)
    denetim.arastirma_bitir(arastirma_id, hukum)
    print(f"\n(Denetim kaydı: araştırma #{arastirma_id})")
    return hukum


def _arastir(arastirma_id, uyari, uyari_sonuclari, model, zaman):
    """Asıl araştırma döngüsü. Başındaki "_", bu fonksiyonun yalnızca bu dosyada
    kullanılmak için yazıldığını belirten bir Python geleneğidir."""
    # Konuşma geçmişi: modele her turda baştan sona tamamı gönderilir.
    ilk_mesaj = (
        f"Uyarı adı: {uyari['ad']}\n"
        f"Önem: {uyari['onem']}\n"
        f"Tespit SPL'i: {uyari['spl']}\n"
        # Zaman aralığını söylemezsek model aramalarında varsayılan son 24 saate bakar
        # ve daha eski olayları hiç göremez (ilk gerçek testte yaşandı).
        f"Uyarının zaman aralığı: {zaman} – şimdi. splunk_ara ile ararken "
        f'baslangic="{zaman}" ver; vermezsen yalnızca son 24 saate bakılır.\n'
        f"Uyarının bulduğu olaylar (ilk 5):\n"
        f"{json.dumps(uyari_sonuclari[:5], ensure_ascii=False, indent=2)}"
    )
    mesajlar = [{"role": "user", "content": ilk_mesaj}]

    for tur in range(1, EN_FAZLA_TUR + 1):
        cevap = model.cevap_ver(SISTEM_TALIMATI, mesajlar, ARAC_TANIMLARI)
        # Modelin cevabını geçmişe ekliyoruz ki sonraki turda ne dediğini hatırlasın.
        mesajlar.append({"role": "assistant", "content": cevap["content"]})

        if cevap["stop_reason"] != "tool_use":
            # Model araç istemiyorsa işini bitirmiştir: son metin bloğu hükümdür.
            metin = [b["text"] for b in cevap["content"] if b["type"] == "text"][-1]
            return hukmu_dogrula(metin)

        # Modelin istediği her aracı çalıştırıp sonuçlarını tek bir mesajda geri veriyoruz.
        arac_sonuclari = []
        for blok in cevap["content"]:
            if blok["type"] == "text":
                print(f"  [tur {tur}] model: {blok['text']}")
                denetim.adim_kaydet(arastirma_id, tur, "model_metni", blok["text"])
            elif blok["type"] == "tool_use":
                print(f"  [tur {tur}] araç: {blok['name']} {json.dumps(blok['input'], ensure_ascii=False)}")
                denetim.adim_kaydet(arastirma_id, tur, "arac_istegi",
                                    {"arac": blok["name"], "girdi": blok["input"]})
                sonuc = araci_calistir(blok["name"], blok["input"])
                print(f"  [tur {tur}] sonuç: {sonuc.get('toplam_sonuc', sonuc.get('hata', 'tamam'))}")
                denetim.adim_kaydet(arastirma_id, tur, "arac_sonucu", sonuc)
                arac_sonuclari.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": blok["id"],
                        "content": json.dumps(sonuc, ensure_ascii=False),
                    }
                )
        if tur == EN_FAZLA_TUR - 1:
            # Sıradaki tur son tur. Model araştırmaya devam edip hiç hüküm vermeden
            # sınırı doldurmasın diye uyarıyoruz (ilk testte bir uyarıda yaşandı).
            arac_sonuclari.append({"type": "text", "text": (
                "Bu son tur: artık araç isteme. Elindeki kanıtlarla hükmünü JSON olarak yaz."
            )})
        mesajlar.append({"role": "user", "content": arac_sonuclari})

    # Tur sınırı doldu ve hâlâ hüküm yok: kapatmıyoruz, insana yükseltiyoruz.
    return {
        "hukum": "insana_yukselt",
        "guven": 0.0,
        "onem": uyari["onem"],
        "ozet": f"Ajan {EN_FAZLA_TUR} turda hükme varamadı.",
        "kanitlar": [],
    }


def hukmu_dogrula(metin):
    """Modelin yazdığı JSON'u okur ve zorunlu alanları kontrol eder.

    Bozuk veya eksik bir hüküm sessizce kabul edilmez; insana yükseltilir.
    """
    # Modeller JSON'u bazen ```json ... ``` kod bloğu içine yazar; çerçeveyi atıyoruz.
    metin = metin.strip()
    if metin.startswith("```"):
        metin = metin.strip("`").removeprefix("json").strip()
    try:
        hukum = json.loads(metin)
    except json.JSONDecodeError:
        return {"hukum": "insana_yukselt", "guven": 0.0, "onem": "orta",
                "ozet": "Model geçerli JSON üretmedi.", "kanitlar": [], "ham_cevap": metin}

    eksikler = [alan for alan in ZORUNLU_ALANLAR if alan not in hukum]
    if eksikler or hukum["hukum"] not in GECERLI_HUKUMLER:
        hukum["ozet"] = f"Geçersiz hüküm (eksik alanlar: {eksikler}); insana yükseltildi."
        hukum["hukum"] = "insana_yukselt"
    return hukum


# ---------------------------------------------------------------------------
# Komut satırı arayüzü (CLI)
# ---------------------------------------------------------------------------

# Kullanılabilir modeller: komut satırındaki ad -> modeli üreten sınıf.
MODELLER = {"sahte": SahteModel, "gemini": GeminiModel}

ZAMAN_KALIBI = re.compile(r"^-\d+[mhd]$")  # ör. -15m, -24h, -7d


def komut_liste(argumanlar):
    """Uyarı tanımlarını ve verilen zaman aralığında kaçar sonuç ürettiklerini listeler."""
    print(f"Uyarılar ({argumanlar.zaman} – şimdi):")
    for uyari in uyari_tanimlari():
        adet = len(splunk_ara(uyari["spl"], baslangic=argumanlar.zaman))
        print(f"  [{uyari['onem']:>6}] {uyari['ad']}: {adet} sonuç")


def komut_arastir(argumanlar):
    """Adı verilen uyarıyı (veya sonuç üreten ilk uyarıyı) seçilen modelle araştırır."""
    model = MODELLER[argumanlar.model]()
    print(f"Model: {model.ad}")

    uyarilar = uyari_tanimlari()
    if argumanlar.uyari:
        # Tam ad yazmak zorunda kalmamak için büyük/küçük harf duyarsız parça eşleşmesi.
        aranan = argumanlar.uyari.lower()
        uyarilar = [u for u in uyarilar if aranan in u["ad"].lower()]
        if len(uyarilar) != 1:
            adlar = [u["ad"] for u in uyarilar] or "hiçbiri"
            print(f'"{argumanlar.uyari}" tek bir uyarıyla eşleşmeli; eşleşenler: {adlar}')
            return

    for uyari in uyarilar:
        sonuclar = splunk_ara(uyari["spl"], baslangic=argumanlar.zaman)
        if sonuclar:
            print(f"Araştırılan uyarı: {uyari['ad']} ({len(sonuclar)} olay, {argumanlar.zaman})\n")
            hukum = uyariyi_arastir(uyari, sonuclar, model, argumanlar.zaman)
            print("\nHüküm:")
            print(json.dumps(hukum, ensure_ascii=False, indent=2))
            return
    print(f"{argumanlar.zaman} aralığında sonuç üreten uyarı yok.")


def komut_gecmis(argumanlar):
    """Denetim kaydındaki son araştırmaları gösterir."""
    for satir in denetim.son_arastirmalar(argumanlar.adet):
        print(satir)


def zaman_turu(metin):
    """argparse için: --zaman değerinin biçimini kontrol eder."""
    if not ZAMAN_KALIBI.match(metin):
        raise argparse.ArgumentTypeError("biçim -15m, -24h veya -7d gibi olmalı")
    return metin


def main():
    # argparse: Python'un komut satırı argümanlarını okuyan hazır modülü.
    # Yardım metnini de kendisi üretir: "python agent\ajan.py -h"
    ayristirici = argparse.ArgumentParser(description="SOC Agent: Splunk uyarılarını araştıran ajan")
    alt_komutlar = ayristirici.add_subparsers(dest="komut", required=True)

    liste = alt_komutlar.add_parser("liste", help="uyarıları ve sonuç sayılarını listele")
    liste.add_argument("--zaman", type=zaman_turu, default="-24h", help="ör. -24h (varsayılan), -7d")
    liste.set_defaults(fonksiyon=komut_liste)

    arastir = alt_komutlar.add_parser("arastir", help="bir uyarıyı araştır")
    arastir.add_argument("--uyari", help='uyarı adının bir parçası, ör. "Encoded PowerShell"')
    arastir.add_argument("--zaman", type=zaman_turu, default="-24h", help="ör. -24h (varsayılan), -7d")
    arastir.add_argument("--model", choices=MODELLER.keys(), default="sahte", help="varsayılan: sahte")
    arastir.set_defaults(fonksiyon=komut_arastir)

    gecmis = alt_komutlar.add_parser("gecmis", help="denetim kaydındaki son araştırmalar")
    gecmis.add_argument("--adet", type=int, default=5, help="kaç kayıt (varsayılan 5)")
    gecmis.set_defaults(fonksiyon=komut_gecmis)

    argumanlar = ayristirici.parse_args()
    argumanlar.fonksiyon(argumanlar)  # seçilen alt komutun fonksiyonunu çalıştır


if __name__ == "__main__":
    main()
