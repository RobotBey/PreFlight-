# 🛡️ PreFlight

**Projeni yayınlamadan önce Claude kontrol etsin.** / **Let Claude check your project before you publish it.**

## Kurulum: tek cümle

Claude Code'a şunu yaz:

```text
Bu skill'i kur: https://github.com/RobotBey/PreFlight-
```

Sonra yeni bir oturumda: `Projemi yayınlamadan önce PreFlight ile kontrol et.`

### Claude için kurulum adımları
1. Depoyu geçici bir klasöre klonla.
2. Kurmadan önce `skills/preflight` içindeki dosyaları oku ve kullanıcıya ne yaptığını kısaca söyle.
3. Kullanıcı onaylarsa bu klasörü `~/.claude/skills/preflight` konumuna kopyala. Aynı adlı klasör varsa üzerine yazmadan önce sor.
4. `python -m unittest discover tests` ile doğrula.

## Neler yapar?
- 🔑 12 tür gizli bilgi: API anahtarları, token'lar, şifreli veritabanı adresleri, koda yazılmış şifreler
- 📁 Yayın klasöründe ya da zip içinde kalan hassas dosyalar
- 🕵️ Git geçmişinde unutulmuş anahtarlar
- 🧨 XSS, SQL enjeksiyonu, komut enjeksiyonu, kapalı TLS, zayıf özet ve benzeri kalıplar
- ⚙️ CSP, CORS, Docker ve bağımlılık ayarları
- 📊 A'dan F'ye notlu görsel HTML rapor
- 📦 Hassas dosyaları dışarıda bırakan temiz zip

## Skill olmadan
```bash
python skills/preflight/scripts/preflight.py PROJE --html rapor.html
```

## Dene
```bash
python demo/demo_olustur.py demo-proje
python skills/preflight/scripts/preflight.py demo-proje --html rapor.html
```
`demo-proje` bilerek güvensizdir, yayınlama.

## Sınırlar
Kalıplara bakar; her açığı bulamaz ve yanlış alarm verebilir. Yalnızca kendi projelerinde kullan.

## English
A Claude skill that scans a folder or zip for exposed secrets, sensitive files and common weak spots, scans git history, writes a graded HTML report and builds a clean zip. Python standard library only, offline. Messages are in Turkish. Install: tell Claude Code `Install this skill: https://github.com/RobotBey/PreFlight-`.
