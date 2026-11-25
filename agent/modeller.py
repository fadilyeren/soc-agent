"""Ajanın "beyni" olan modeller.

Şimdilik yalnızca SahteModel var: ücretsiz, internetsiz ve her seferinde aynı
şeyi yapan bir taklit. Gerçek model (Claude Haiku 5.5) sonra buraya ikinci bir
sınıf olarak eklenecek. İkisi de aynı biçimde cevap verdiği için ajan döngüsü
hangisiyle konuştuğunu bilmek zorunda kalmayacak.

Cevap biçimi (Anthropic API'nin cevabıyla aynı):
    {"stop_reason": "tool_use" veya "end_turn", "content": [blok, blok, ...]}
"""

import json


class SahteModel:
    """Senaryosu önceden yazılmış sahte model.

    Sınıf (class): Birbiriyle ilgili verileri ve fonksiyonları bir arada tutan
    kalıp. "model = SahteModel()" ile bu kalıptan bir nesne üretilir ve
    "model.cevap_ver(...)" diye fonksiyonu çağrılır.
    """

    ad = "sahte-model"

    def cevap_ver(self, sistem, mesajlar, araclar):
        """Konuşma geçmişine bakıp sıradaki adımı döner.

        Gerçek bir model sistem talimatını, mesajları ve araç listesini okuyup
        düşünür. Sahte model yalnızca kaç araç sonucu geldiğini sayar:
        - Hiç araç sonucu yoksa: bir Splunk araması ister.
        - Bir araç sonucu geldiyse: hükmünü verir.
        """
        arac_sonuclari = self._arac_sonuclarini_bul(mesajlar)

        if len(arac_sonuclari) == 0:
            return {
                "stop_reason": "tool_use",
                "content": [
                    {"type": "text", "text": "Uyarıdaki süreçlerin bağlamına bakacağım."},
                    {
                        "type": "tool_use",
                        "id": "arac_1",
                        "name": "splunk_ara",
                        "input": {
                            "spl": "index=sysmon EventID=1 | head 5 "
                            "| table _time, host, Image, CommandLine, ParentImage",
                            "baslangic": "-24h",
                        },
                    },
                ],
            }

        # Son araç sonucunu okuyup kaç satır geldiğini hükme kanıt olarak yazıyoruz.
        son_sonuc = json.loads(arac_sonuclari[-1]["content"])
        satir_sayisi = son_sonuc.get("toplam_sonuc", 0)

        hukum = {
            "hukum": "insana_yukselt",
            "guven": 0.5,
            "onem": "orta",
            "ozet": "Sahte model gerçek bir analiz yapmaz; döngünün çalıştığını göstermek için hep insana yükseltir.",
            "kanitlar": [f"splunk_ara (arac_1): {satir_sayisi} süreç olayı döndü"],
            "mitre": [],
            "onerilen_aksiyonlar": ["Bir analist uyarıyı incelesin"],
            "acik_sorular": [],
        }
        return {
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": json.dumps(hukum, ensure_ascii=False)}],
        }

    def _arac_sonuclarini_bul(self, mesajlar):
        """Mesaj geçmişindeki tüm araç sonucu (tool_result) bloklarını toplar."""
        bulunanlar = []
        for mesaj in mesajlar:
            # Bazı mesajların içeriği düz metin, bazılarınınki blok listesi.
            if isinstance(mesaj["content"], list):
                for blok in mesaj["content"]:
                    if blok.get("type") == "tool_result":
                        bulunanlar.append(blok)
        return bulunanlar
