"""Denetim kaydı (audit log): ajanın her araştırmasını ve her adımını SQLite'a yazar.

Neden? Bir SOC'ta "ajan bu uyarıyı neden kapattı, hangi sorguları çalıştırdı?"
sorusunun cevabı her zaman geriye dönüp bulunabilmeli.

SQLite: Ayrı bir sunucu gerektirmeyen, tek bir dosyadan oluşan veritabanı.
Python'la birlikte gelir (sqlite3), ayrıca kurmak gerekmez.

Son kayıtları görmek için (proje klasöründen):
    .venv\\Scripts\\python.exe agent\\denetim.py
"""

import json
import sqlite3
from datetime import datetime
from pathlib import Path

# Veritabanı dosyası: <proje>/data/denetim.sqlite (.gitignore sayesinde repoya girmez).
# __file__ bu dosyanın yolu; .parent.parent bir üst klasöre, yani projenin köküne çıkar.
VERITABANI = Path(__file__).parent.parent / "data" / "denetim.sqlite"

# İki tablo:
# - arastirmalar: her uyarı araştırması için bir satır (sonuç ve hüküm burada)
# - adimlar: araştırmadaki her adım (modelin sözü, araç isteği, araç sonucu)
TABLOLAR = """
CREATE TABLE IF NOT EXISTS arastirmalar (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    baslangic   TEXT NOT NULL,
    bitis       TEXT,
    uyari_adi   TEXT NOT NULL,
    model       TEXT NOT NULL,
    hukum       TEXT,
    guven       REAL,
    onem        TEXT,
    hukum_json  TEXT
);
CREATE TABLE IF NOT EXISTS adimlar (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    arastirma_id  INTEGER NOT NULL REFERENCES arastirmalar(id),
    zaman         TEXT NOT NULL,
    tur           INTEGER NOT NULL,
    tip           TEXT NOT NULL,
    icerik        TEXT NOT NULL
);
"""


def simdi():
    """Şu anki zamanı saniye hassasiyetinde metin olarak döner, ör. 2026-11-25T15:40:12."""
    return datetime.now().isoformat(timespec="seconds")


def baglan():
    """Veritabanına bağlanır; dosya veya tablolar yoksa oluşturur."""
    VERITABANI.parent.mkdir(exist_ok=True)  # data/ klasörü yoksa oluştur
    baglanti = sqlite3.connect(VERITABANI)
    baglanti.executescript(TABLOLAR)
    return baglanti


def arastirma_baslat(uyari_adi, model_adi):
    """Yeni bir araştırma satırı açar ve numarasını (id) döner."""
    # "with" bloğu bitince değişiklikler otomatik kaydedilir (commit).
    with baglan() as baglanti:
        # "?" yer tutucuları: değerleri SQL metnine elle yapıştırmak yerine böyle
        # veriyoruz. Bu, SQL enjeksiyonuna karşı korur (logdan gelen bir uyarı
        # adı bile veritabanını bozamaz).
        imlec = baglanti.execute(
            "INSERT INTO arastirmalar (baslangic, uyari_adi, model) VALUES (?, ?, ?)",
            (simdi(), uyari_adi, model_adi),
        )
        return imlec.lastrowid


def adim_kaydet(arastirma_id, tur, tip, icerik):
    """Araştırmanın bir adımını kaydeder. tip: model_metni / arac_istegi / arac_sonucu."""
    with baglan() as baglanti:
        baglanti.execute(
            "INSERT INTO adimlar (arastirma_id, zaman, tur, tip, icerik) VALUES (?, ?, ?, ?, ?)",
            (arastirma_id, simdi(), tur, tip, json.dumps(icerik, ensure_ascii=False)),
        )


def arastirma_bitir(arastirma_id, hukum):
    """Araştırmayı kapatır ve hükmü yazar."""
    with baglan() as baglanti:
        baglanti.execute(
            "UPDATE arastirmalar SET bitis=?, hukum=?, guven=?, onem=?, hukum_json=? WHERE id=?",
            (
                simdi(),
                hukum.get("hukum"),
                hukum.get("guven"),
                hukum.get("onem"),
                json.dumps(hukum, ensure_ascii=False),
                arastirma_id,
            ),
        )


def son_arastirmalar(adet=5):
    """Son araştırmaları, her biri tek satırlık metin olarak döner."""
    with baglan() as baglanti:
        satirlar = baglanti.execute(
            """
            SELECT a.id, a.baslangic, a.uyari_adi, a.model, a.hukum, COUNT(d.id)
            FROM arastirmalar a LEFT JOIN adimlar d ON d.arastirma_id = a.id
            GROUP BY a.id ORDER BY a.id DESC LIMIT ?
            """,
            (adet,),
        ).fetchall()
    return [
        f"#{id_} {baslangic} | {uyari_adi} | {model} | {hukum} | {adim_sayisi} adım"
        for id_, baslangic, uyari_adi, model, hukum, adim_sayisi in satirlar
    ]


if __name__ == "__main__":
    print(f"Veritabanı: {VERITABANI}\n")
    for satir in son_arastirmalar():
        print(satir)
