"""Ajanın "beyni" olan modeller.

- SahteModel: ücretsiz, internetsiz ve her seferinde aynı şeyi yapan bir taklit.
  Geliştirme ve test için.
- GeminiModel: gerçek model (Google Gemini, ücretsiz katman).

İkisi de aynı biçimde cevap verdiği için ajan döngüsü (ajan.py) hangisiyle
konuştuğunu bilmek zorunda kalmaz. Model değiştirmek = bu dosyaya yeni bir sınıf eklemek.

Cevap biçimi (Anthropic API'nin cevabıyla aynı):
    {"stop_reason": "tool_use" veya "end_turn", "content": [blok, blok, ...]}
"""

import json
import os
import time

from dotenv import load_dotenv

load_dotenv()  # .env dosyasındaki GEMINI_API_KEY'i ortam değişkeni olarak yükler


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


class GeminiModel:
    """Google Gemini ile konuşan gerçek model.

    Ajan döngüsü mesajları Anthropic biçiminde tutuyor. Gemini'nin biçimi farklı
    olduğu için bu sınıf bir "çevirmen" gibi çalışır:
    1. Mesaj geçmişini ve araç tanımlarını Gemini biçimine çevirir,
    2. Gemini'ye gönderir,
    3. Gelen cevabı yeniden Anthropic biçimine çevirip döner.
    """

    # Ana model yoğunsa (503), süre aştıysa (504), kota dolduysa (429) veya kaldırıldıysa (404) sıradakini dener.
    MODEL_SIRASI = ["gemini-3.6-flash", "gemini-3.5-flash", "gemini-3.8-flash", "gemini-3.1-flash-lite"]

    def __init__(self):
        # Kütüphaneyi burada içe aktarıyoruz ki sahte modeli kullanan biri
        # google-genai kurmadan da projeyi çalıştırabilsin.
        from google import genai
        from google.genai import types

        self.types = types
        self.istemci = genai.Client(
            api_key=os.environ["GEMINI_API_KEY"],
            http_options={"timeout": 180000},  # 3 dk içinde cevap gelmezse hata say
        )
        self.ad = self.MODEL_SIRASI[0]
        self.arac_sayaci = 0  # her araç isteğine benzersiz bir id vermek için

    def cevap_ver(self, sistem, mesajlar, araclar):
        """Sistem talimatı + konuşma geçmişi + araç listesi -> modelin sıradaki adımı."""
        t = self.types
        ayarlar = t.GenerateContentConfig(
            system_instruction=sistem,
            tools=[t.Tool(function_declarations=[self._arac_cevir(a) for a in araclar])],
            # Kütüphanenin araçları kendi kendine çalıştırmasını kapatıyoruz:
            # araçları ajan.py çalıştırır ve her adımı denetim kaydına yazar.
            automatic_function_calling=t.AutomaticFunctionCallingConfig(disable=True),
            temperature=0,  # aynı uyarıya mümkün olduğunca aynı cevap (tekrarlanabilirlik)
        )
        # Gemini bazen hiçbir metin ya da araç isteği içermeyen boş bir cevap döner
        # (ilk gerçek testte yaşandı). Boş cevabı hüküm saymak yerine 2 kez daha soruyoruz.
        for deneme in range(3):
            cevap = self._gonder(self._gecmisi_cevir(mesajlar), ayarlar)
            sonuc = self._cevabi_cevir(cevap)
            bos = all(b["type"] == "text" and not b["text"].strip() for b in sonuc["content"])
            if not bos:
                return sonuc
            aday = cevap.candidates[0] if cevap.candidates else None
            print(f"  [model] {self.ad} boş cevap döndü (bitiş nedeni: "
                  f"{aday.finish_reason if aday else 'aday yok'}), tekrar soruluyor")
        return sonuc

    # --- Gemini'ye gönderme (tekrar deneme ile) ---

    def _gonder(self, icerik, ayarlar):
        from google.genai import errors

        for bekleme in (0, 20, 60):  # ücretsiz katman sık sık "yoğun" der; bekleyip tekrar dene
            if bekleme:
                print(f"  [model] tüm modeller yoğun, {bekleme} sn bekleniyor")
                time.sleep(bekleme)
            for model in self.MODEL_SIRASI:
                try:
                    cevap = self.istemci.models.generate_content(
                        model=model, contents=icerik, config=ayarlar
                    )
                    self.ad = model
                    return cevap
                except errors.APIError as hata:
                    if hata.code not in (404, 429, 500, 503, 504):
                        raise  # beklenmeyen hata: gizlemiyoruz
                    print(f"  [model] {model}: {hata.code}")
        raise RuntimeError("Gemini'ye ulaşılamadı (tüm modeller ve denemeler başarısız).")

    # --- Çeviri: Anthropic biçimi -> Gemini biçimi ---

    def _arac_cevir(self, arac):
        """Anthropic araç tanımı (name, description, input_schema) -> Gemini FunctionDeclaration."""
        return self.types.FunctionDeclaration(
            name=arac["name"],
            description=arac["description"],
            parameters_json_schema=arac["input_schema"],
        )

    def _gecmisi_cevir(self, mesajlar):
        """Mesaj listesini Gemini'nin Content listesine çevirir.

        Gemini'de rol adları "user" ve "model"dir (Anthropic'te "assistant").
        Araç sonucunu geri verirken aracın ADINI da istediği için, hangi id'nin
        hangi araca ait olduğunu bir sözlükte tutuyoruz.
        """
        t = self.types
        id_den_ada = {}
        id_den_gemini_id = {}  # Gemini 3 her araç çağrısına kendi id'sini veriyor; sonuçla eşleşmeli
        icerik = []
        for mesaj in mesajlar:
            parcalar = []
            if isinstance(mesaj["content"], str):
                parcalar.append(t.Part(text=mesaj["content"]))
            else:
                for blok in mesaj["content"]:
                    if blok["type"] == "text":
                        parcalar.append(t.Part(text=blok["text"]))
                    elif blok["type"] == "tool_use":
                        id_den_ada[blok["id"]] = blok["name"]
                        id_den_gemini_id[blok["id"]] = blok.get("gemini_id")
                        parcalar.append(t.Part(
                            function_call=t.FunctionCall(
                                id=blok.get("gemini_id"), name=blok["name"], args=blok["input"]
                            ),
                            # Gemini 3, kendi araç isteğini geri gönderirken bu imzayı istiyor.
                            thought_signature=blok.get("imza"),
                        ))
                    elif blok["type"] == "tool_result":
                        parcalar.append(t.Part(function_response=t.FunctionResponse(
                            id=id_den_gemini_id[blok["tool_use_id"]],
                            name=id_den_ada[blok["tool_use_id"]],
                            response={"sonuc": json.loads(blok["content"])},
                        )))
            rol = "model" if mesaj["role"] == "assistant" else "user"
            icerik.append(t.Content(role=rol, parts=parcalar))
        return icerik

    # --- Çeviri: Gemini cevabı -> Anthropic biçimi ---

    def _cevabi_cevir(self, cevap):
        bloklar = []
        metin = ""  # model uzun metni birkaç parçaya bölebilir; hepsini birleştiriyoruz
        aday = cevap.candidates[0] if cevap.candidates else None
        parcalar = (aday.content.parts or []) if aday and aday.content else []
        for parca in parcalar:
            if parca.function_call:
                self.arac_sayaci += 1
                bloklar.append({
                    "type": "tool_use",
                    "id": f"arac_{self.arac_sayaci}",
                    "gemini_id": parca.function_call.id,
                    "name": parca.function_call.name,
                    "input": dict(parca.function_call.args or {}),
                    "imza": parca.thought_signature,
                })
            elif parca.text and not parca.thought:
                metin += parca.text

        if metin.strip():
            # Metni araç isteklerinin önüne koyuyoruz (model önce açıklar, sonra araç ister).
            bloklar.insert(0, {"type": "text", "text": metin})

        if not bloklar:
            # Boş cevap (ör. güvenlik filtresi): ajan bunu geçersiz hüküm sayıp insana yükseltir.
            bloklar.append({"type": "text", "text": ""})

        arac_var = any(b["type"] == "tool_use" for b in bloklar)
        return {"stop_reason": "tool_use" if arac_var else "end_turn", "content": bloklar}
