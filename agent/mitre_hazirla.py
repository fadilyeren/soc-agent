"""MITRE ATT&CK verisinden küçük bir teknik listesi üretir (bir kez çalıştırılır).

Girdi : data/mitre/enterprise-attack.json  (MITRE'nin resmi STIX dosyası, ~55 MB, repoya girmez)
Çıktı : agent/mitre_teknikleri.json        (yalnızca gereken alanlar, repoya girer)

STIX: Tehdit istihbaratını paylaşmak için kullanılan standart JSON biçimi. Dosyada
"objects" adlı uzun bir liste var; teknikler bu listede type="attack-pattern" olan nesneler.

Kaynak: https://github.com/mitre-attack/attack-stix-data (v20.1, 2026-11-05 indirildi)

Çalıştırma (proje klasöründen):
    .venv\\Scripts\\python.exe agent\\mitre_hazirla.py
"""

import json
import re
from pathlib import Path

PROJE = Path(__file__).parent.parent
GIRDI = PROJE / "data" / "mitre" / "enterprise-attack.json"
CIKTI = Path(__file__).parent / "mitre_teknikleri.json"

ACIKLAMA_SINIRI = 600  # karakter; modele gereksiz uzun metin göndermemek için


def kisa_aciklama(metin):
    """Açıklamanın ilk paragrafını alır, kaynak ve HTML etiketlerini siler, çok uzunsa kısaltır."""
    ilk_paragraf = metin.split("\n")[0]
    ilk_paragraf = re.sub(r"\(Citation:[^)]*\)", "", ilk_paragraf)  # (Citation: ...) etiketleri
    ilk_paragraf = re.sub(r"</?code>", "", ilk_paragraf)  # <code> ve </code>
    ilk_paragraf = ilk_paragraf.strip()
    if len(ilk_paragraf) > ACIKLAMA_SINIRI:
        ilk_paragraf = ilk_paragraf[:ACIKLAMA_SINIRI].rsplit(" ", 1)[0] + "..."
    return ilk_paragraf


def teknik_id_bul(nesne):
    """Nesnenin MITRE kimliğini (ör. T1059.001) dış referanslarından bulur."""
    for referans in nesne.get("external_references", []):
        if referans.get("source_name") == "mitre-attack":
            return referans.get("external_id")
    return None


def main():
    veri = json.loads(GIRDI.read_text(encoding="utf-8"))

    teknikler = {}
    for nesne in veri["objects"]:
        if nesne.get("type") != "attack-pattern":
            continue
        # İptal edilmiş veya kullanımdan kaldırılmış teknikleri almıyoruz.
        if nesne.get("revoked") or nesne.get("x_mitre_deprecated"):
            continue
        teknik_id = teknik_id_bul(nesne)
        if not teknik_id:
            continue
        teknikler[teknik_id] = {
            "ad": nesne["name"],
            # Taktikler: tekniğin saldırının hangi aşamasında kullanıldığı, ör. execution.
            "taktikler": [faz["phase_name"] for faz in nesne.get("kill_chain_phases", [])],
            "platformlar": nesne.get("x_mitre_platforms", []),
            "aciklama": kisa_aciklama(nesne.get("description", "")),
        }

    # sorted: teknikleri ID sırasına dizer, dosya her üretimde aynı sırada olur.
    sirali = dict(sorted(teknikler.items()))
    CIKTI.write_text(json.dumps(sirali, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(sirali)} teknik yazıldı: {CIKTI} ({CIKTI.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
