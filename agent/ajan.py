"""Ajan döngüsü: bir uyarıyı alır, modelle araçlar arasında gidip gelerek araştırır
ve sonunda kanıtlı bir JSON hüküm üretir.

Çalıştırma (proje klasöründen):
    .venv\\Scripts\\python.exe agent\\ajan.py
"""

import json

import denetim
from araclar import ARAC_TANIMLARI, araci_calistir
from modeller import SahteModel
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
Bitirdiğinde yalnızca şu alanları içeren bir JSON yaz: hukum, guven, onem, ozet,
kanitlar, mitre, onerilen_aksiyonlar, acik_sorular."""


def uyariyi_arastir(uyari, uyari_sonuclari, model):
    """Tek bir uyarıyı araştırır, her adımı denetim kaydına yazar ve hükmü (dict) döner."""
    arastirma_id = denetim.arastirma_baslat(uyari["ad"], model.ad)
    hukum = _arastir(arastirma_id, uyari, uyari_sonuclari, model)
    denetim.arastirma_bitir(arastirma_id, hukum)
    print(f"\n(Denetim kaydı: araştırma #{arastirma_id})")
    return hukum


def _arastir(arastirma_id, uyari, uyari_sonuclari, model):
    """Asıl araştırma döngüsü. Başındaki "_", bu fonksiyonun yalnızca bu dosyada
    kullanılmak için yazıldığını belirten bir Python geleneğidir."""
    # Konuşma geçmişi: modele her turda baştan sona tamamı gönderilir.
    ilk_mesaj = (
        f"Uyarı adı: {uyari['ad']}\n"
        f"Önem: {uyari['onem']}\n"
        f"Tespit SPL'i: {uyari['spl']}\n"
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
                print(f"  [tur {tur}] sonuç: {sonuc.get('toplam_sonuc', sonuc.get('hata'))}")
                denetim.adim_kaydet(arastirma_id, tur, "arac_sonucu", sonuc)
                arac_sonuclari.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": blok["id"],
                        "content": json.dumps(sonuc, ensure_ascii=False),
                    }
                )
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


if __name__ == "__main__":
    model = SahteModel()
    print(f"Model: {model.ad}\n")

    # Son 24 saatte sonuç üreten ilk uyarıyı bulup onu araştırıyoruz.
    for uyari in uyari_tanimlari():
        sonuclar = splunk_ara(uyari["spl"], baslangic="-24h")
        if sonuclar:
            print(f"Araştırılan uyarı: {uyari['ad']} ({len(sonuclar)} olay)")
            hukum = uyariyi_arastir(uyari, sonuclar, model)
            print("\nHüküm:")
            print(json.dumps(hukum, ensure_ascii=False, indent=2))
            break
    else:
        # for döngüsünün "else" kısmı, döngü break olmadan biterse çalışır.
        print("Son 24 saatte sonuç üreten uyarı yok.")
