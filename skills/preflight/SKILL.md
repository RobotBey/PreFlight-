---
name: preflight
description: Bir projeyi yayınlamadan, GitHub'a yüklemeden ya da ziplemeden önce güvenlik kontrolü yapar, puanlı görsel rapor çıkarır, bulguları izinle düzeltir. "yayınlayacağım", "deploy", "GitHub'a yükle", "zip yap", "güvenlik açığı var mı", "security check before publish" dendiğinde kullan.
---

# PreFlight

Betik bu klasördeki `scripts/preflight.py`. Yalnızca Python gerekir, internete bağlanmaz.

## 1. Tara

```
python <skill klasörü>/scripts/preflight.py <proje> --gecmis --html <proje dışında>/rapor.html
```

`<proje>` klasör ya da `.zip` olabilir. Git deposu değilse `--gecmis` atlanır.

## 2. Doğrula

Her YÜKSEK ve ORTA bulgunun satırını oku; gerçek sorun mu yanlış alarm mı ayır. Gizli değerleri yanıtta asla tekrar etme.

## 3. Betiğin göremediğini incele

Web projesiyse `references/duzeltme-rehberi.md` içindeki "Elle inceleme" listesini uygula. Mümkünse açığı yalnızca yerel kopyada deneyerek kanıtla; yayındaki başka kimsenin sistemine istek atma.

## 4. Raporla

Not ve puan, ardından en önemliden başlayarak: ne, nerede, ne olabilir, nasıl düzelir. Yanlış alarmları ayrıca belirt.

## 5. Düzelt (yalnızca kullanıcı isterse)

Önce yapılacak değişiklikleri listele ve onay al. Her düzeltmeden sonra yeniden tara, projenin testleri varsa çalıştır. Önce ve sonra notunu göster.

## 6. Paketle

Elle yükleme (zip, sürükle-bırak) yapılacaksa: `--paketle temiz.zip`, ardından zip'i de tara.

## Kurallar

- Sormadan dosya silme, değiştirme, git geçmişini yeniden yazma ya da anahtar iptal etme.
- Yayınlanmış bir anahtarı silmek yetmez; yenilenmesi gerekir.
- Temiz sonuca "güvenli" deme; neye bakıldığını söyle.
