# Düzeltme rehberi

## Elle inceleme (web)
1. Yetki sunucuda mı kontrol ediliyor, yoksa düğme yalnızca arayüzde mi gizleniyor?
2. Kimlik numarasını değiştiren biri başkasının kaydını görebiliyor ya da silebiliyor mu?
3. API yanıtında görülmemesi gereken alan var mı (şifre özeti, cevap anahtarı, e-posta listesi)?
4. Girişte ve kayıtta deneme sınırı var mı?
5. Oturum çerezi `HttpOnly; Secure; SameSite` mi, çıkışta sunucuda siliniyor mu?
6. Yüklenen dosyanın türü ve boyutu sınırlı mı?
7. Hata mesajları dosya yolu ya da yığın izi sızdırıyor mu?

## Sık düzeltmeler
| Sorun | Düzeltme |
|---|---|
| Koda yazılmış anahtar | `os.environ["AD"]` / `process.env.AD`; `.env` dosyasını `.gitignore`'a ekle |
| SQL birleştirme | `cur.execute("... WHERE id = ?", (id,))` |
| `shell=True` | `subprocess.run(["komut", deger])` |
| innerHTML | `el.textContent = deger` |
| CSP yok | `Content-Security-Policy: default-src 'self'` ile başla, gerekeni ekle |
| Token localStorage'da | Sunucudan `HttpOnly` çerez ver |
