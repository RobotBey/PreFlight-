"""PreFlight: pre-publish check for a project folder or a .zip.

  python preflight.py PATH [--html rapor.html] [--gecmis] [--paketle temiz.zip] [--json]

Standard library only, offline. It never edits the project; --html and --paketle create NEW files only.
Secret values are never printed. Exit code: 1 if there is a HIGH finding, 2 on wrong usage, else 0.
"""
import argparse
import datetime
import fnmatch
import html
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next"}
MAX_BYTES = 1_000_000
PUBLIC_DIRS = {"public", "static", "www", "wwwroot", "htdocs"}
HIGH, MEDIUM, LOW = "YÜKSEK", "ORTA", "DÜŞÜK"
ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}
WEIGHT = {HIGH: 25, MEDIUM: 6, LOW: 2}

SECRET_FIX = "Değeri koddan çıkar, ortam değişkenine taşı. Daha önce paylaşıldıysa sağlayıcıdan iptal edip yenile."
SECRETS = [
    ("Özel anahtar", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("AWS erişim anahtarı", r"\bAKIA[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    ("Anthropic API anahtarı", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI benzeri API anahtarı", r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}"),
    ("Google API anahtarı", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Stripe canlı anahtarı", r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Discord webhook", r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]{30,}"),
    ("Telegram bot token", r"\b\d{8,10}:AA[\w-]{33}\b"),
    ("Şifreli bağlantı adresi", r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s:@/]+:([^\s@/]{4,})@"),
    ("Koda yazılmış şifre/anahtar", r"""(?i)\b[\w-]*(?:password|passwd|sifre|şifre|secret|api[_-]?key|token)[\w-]*["']?\s*[:=]\s*["']([^"'\s]{6,})["']"""),
]
PLACEHOLDER = re.compile(r"(?i)example|örnek|ornek|changeme|değiştir|degistir|your[_-]|xxx|\*\*\*|<.*>|\$\{|process\.env|os\.environ|buraya|^(?:current|new)-password$")

# (title, severity, category, regex, extensions, how to fix)
RULES = [
    ("eval ile kod çalıştırma", MEDIUM, "Kod", r"(?<![\w.])eval\s*\(", ".js .ts .jsx .tsx .py .html .php", "eval yerine JSON.parse ya da açık bir eşleme tablosu kullan."),
    ("innerHTML'e değişken atama (XSS)", MEDIUM, "Web", r"\.innerHTML\s*\+?=(?!=)(?!\s*[\"'`][^\"'`$]*[\"'`]\s*;)", ".js .ts .jsx .tsx .html", "textContent kullan ya da veriyi HTML'den kaçır."),
    ("dangerouslySetInnerHTML", MEDIUM, "Web", r"dangerouslySetInnerHTML", ".jsx .tsx .js .ts", "Metni normal JSX içinde göster; HTML şartsa temizle."),
    ("Kabuk üzerinden komut çalıştırma", HIGH, "Kod", r"shell\s*=\s*True|os\.system\s*\(", ".py", "Komutu liste olarak ver: subprocess.run([...])."),
    ("Metin birleştirerek SQL sorgusu (SQL enjeksiyonu)", HIGH, "Kod", r"(?i)execute\w*\s*\(\s*(?:f[\"']|[\"'`].*(?:SELECT|INSERT|UPDATE|DELETE).*(?:[\"']\s*[+%]|\$\{))", ".py .js .ts .php", "Parametreli sorgu kullan."),
    ("Güvensiz veri yükleme", HIGH, "Kod", r"pickle\.loads?\s*\(|yaml\.load\s*\((?!.*Safe)", ".py", "json ya da yaml.safe_load kullan."),
    ("TLS doğrulaması kapalı", HIGH, "Kod", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false", ".py .js .ts", "Sertifika doğrulamasını açık bırak."),
    ("Zayıf özet algoritması", MEDIUM, "Kod", r"hashlib\.(?:md5|sha1)\s*\(|createHash\(\s*[\"'](?:md5|sha1)", ".py .js .ts", "Şifre için PBKDF2, bcrypt ya da argon2; bütünlük için SHA-256."),
    ("CORS herkese açık", MEDIUM, "Yapılandırma", r"Access-Control-Allow-Origin[\"']?\s*[,:=]\s*[\"']?\*|origin\s*:\s*[\"']\*[\"']", ".py .js .ts .toml .json", "Yalnızca kendi alan adına izin ver."),
    ("Hata ayıklama modu açık", MEDIUM, "Yapılandırma", r"(?i)\bdebug\s*=\s*True\b", ".py", "Yayında debug kapalı olmalı."),
    ("Token tarayıcı deposunda", MEDIUM, "Web", r"(?i)localStorage\.setItem\(\s*[\"'][^\"']*(?:token|password|sifre|secret)", ".js .ts .jsx .tsx .html", "Oturumu HttpOnly çerezde tut."),
    ("Şifresiz http bağlantısı", LOW, "Web", r"(?:src|href|action)\s*=\s*[\"']http://(?!localhost|127\.0\.0\.1|www\.w3\.org)", ".html .jsx .tsx", "https kullan."),
]

SENSITIVE = [".env", ".env.*", "secrets*.json", "credentials*.json", "*.pem", "*.pfx", "*.p12", "*.key", "id_rsa", "id_ed25519", "*.sqlite", "*.db", "db.json"]
EXAMPLES = ("*.example", "*.example.*", "*.sample", "*.template")


def matches(name, patterns):
    return any(fnmatch.fnmatch(name.lower(), p) for p in patterns)


def is_sensitive(name):
    return matches(name, SENSITIVE) and not matches(name, EXAMPLES)


def read_project(path):
    """Yields (relative path, bytes or None when too large/unreadable). Zips are read in memory, never extracted."""
    if os.path.isfile(path):
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir() or SKIP_DIRS & set(info.filename.split("/")[:-1]):
                    continue
                yield info.filename, (archive.read(info) if info.file_size <= MAX_BYTES else None)
        return
    for folder, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            full = os.path.join(folder, name)
            data = None
            try:
                if os.path.getsize(full) <= MAX_BYTES:
                    with open(full, "rb") as handle:
                        data = handle.read()
            except OSError:
                pass
            yield os.path.relpath(full, path).replace(os.sep, "/"), data


def ignored(rel, patterns):
    return any(fnmatch.fnmatch(rel, p) or any(fnmatch.fnmatch(part, p) for part in rel.split("/")) for p in patterns)


def secret_in(line):
    for label, pattern in SECRETS:
        match = re.search(pattern, line)
        if match and not PLACEHOLDER.search(match.group(match.lastindex or 0)):
            return label
    return None


def finding(severity, category, title, file, line, fix):
    return dict(severity=severity, category=category, title=title, file=file, line=line, fix=fix)


def scan(path):
    out, files = [], list(read_project(path))
    is_zip = os.path.isfile(path)
    patterns = []
    for rel, data in files:
        if rel == ".gitignore" and data:
            patterns = [x.strip().strip("/") for x in data.decode("utf-8", "replace").splitlines() if x.strip() and x[0] not in "#!"]
    names, texts = {rel.rsplit("/", 1)[-1] for rel, _ in files}, {}
    for rel, data in files:
        name = rel.rsplit("/", 1)[-1]
        served = bool(PUBLIC_DIRS & set(rel.lower().split("/")[:-1]))
        hidden = not is_zip and ignored(rel, patterns)
        if is_sensitive(name):
            fix = "Dosyayı paylaşılan yerden çıkar ve .gitignore'a ekle. İçindeki anahtarlar paylaşıldıysa yenile."
            if served or is_zip:
                out.append(finding(HIGH, "Hassas dosya", "Hassas dosya yayınlanacak pakette" if is_zip else "Hassas dosya yayın klasöründe", rel, 0, fix))
            elif not hidden:
                out.append(finding(HIGH, "Hassas dosya", "Hassas dosya .gitignore'da değil", rel, 0, fix))
            else:
                out.append(finding(LOW, "Hassas dosya", "Git dışında ama elle yüklemede çıkarılmalı", rel, 0, "--paketle ile temiz bir zip üret."))
        if data is None or b"\0" in data:
            continue
        text = data.decode("utf-8", "replace")
        ext = os.path.splitext(name)[1].lower()
        texts[rel] = text
        test_file = "test" in rel.lower() or matches(name, EXAMPLES)
        for number, line in enumerate(text.splitlines(), 1):
            label = secret_in(line)
            if label:
                level = MEDIUM if test_file or (hidden and not served) else HIGH
                out.append(finding(level, "Gizli bilgi", label, rel, number, SECRET_FIX))
            if len(line) > 2000:
                continue  # minified code
            for title, severity, category, pattern, extensions, fix in RULES:
                if ext in extensions.split() and re.search(pattern, line):
                    out.append(finding(severity, category, title, rel, number, fix))

    # project-wide checks
    blob = "\n".join(texts.values())
    if "index.html" in names and "Content-Security-Policy" not in blob:
        out.append(finding(MEDIUM, "Web", "İçerik Güvenlik Politikası (CSP) yok", "(proje)", 0, "_headers, sunucu kodu ya da meta etiketiyle CSP ekle."))
    if re.search(r"Set-Cookie", blob) and not re.search(r"HttpOnly", blob):
        out.append(finding(MEDIUM, "Web", "Çerezde HttpOnly yok", "(proje)", 0, "Oturum çerezine HttpOnly, Secure ve SameSite ekle."))
    for rel, text in texts.items():
        name = rel.rsplit("/", 1)[-1]
        if name == "package.json" and '"dependencies"' in text and not names & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
            out.append(finding(LOW, "Bağımlılık", "Kilit dosyası yok", rel, 0, "npm install ile package-lock.json üret ve depoya ekle."))
        if name == "requirements.txt":
            for number, line in enumerate(text.splitlines(), 1):
                if line.strip() and line.strip()[0] not in "#-" and "==" not in line:
                    out.append(finding(LOW, "Bağımlılık", "Sürümü sabitlenmemiş paket", rel, number, "paket==sürüm biçiminde sabitle."))
        if name == "Dockerfile":
            if re.search(r"(?m)^FROM\s+\S+:latest\b", text):
                out.append(finding(LOW, "Yapılandırma", "Docker imajı :latest", rel, 0, "Belirli bir sürüm etiketi kullan."))
            if not re.search(r"(?m)^USER\s+(?!root)\S+", text):
                out.append(finding(MEDIUM, "Yapılandırma", "Konteyner root olarak çalışıyor", rel, 0, "Dockerfile'a USER satırı ekle."))
    return sorted(out, key=lambda f: (ORDER[f["severity"]], f["category"], f["file"], f["line"])), len(files)


def scan_history(path):
    """Secrets that were committed at any time, even if the file is clean today."""
    if not shutil.which("git"):
        return None
    result = subprocess.run(["git", "-C", path, "log", "--all", "-p", "--no-color", "--unified=0", "--format=commit %h"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        return None
    out, seen, commit, file = [], set(), "", ""
    for line in result.stdout.splitlines():
        if line.startswith("commit "):
            commit = line[7:]
        elif line.startswith("+++ "):
            file = line[6:]
        elif line.startswith("+"):
            label = secret_in(line[1:])
            if label and (file, label) not in seen:
                seen.add((file, label))
                out.append(finding(HIGH, "Git geçmişi", f"{label} (commit {commit})", file, 0, "Silmek yetmez: anahtarı iptal edip yenile."))
    return out


def score(findings):
    """100 minus weights; the same rule counts at most three times so one habit does not swallow the score."""
    seen, total = {}, 100
    for f in findings:
        seen[f["title"]] = seen.get(f["title"], 0) + 1
        if seen[f["title"]] <= 3:
            total -= WEIGHT[f["severity"]]
    total = max(total, 0)
    grade = "A" if total >= 90 else "B" if total >= 75 else "C" if total >= 55 else "D" if total >= 35 else "F"
    if any(f["severity"] == HIGH for f in findings) and grade in "AB":
        grade = "C"
    return total, grade


def package(path, target, findings):
    """Creates a clean zip: no sensitive files and no file holding a HIGH secret."""
    bad = {f["file"] for f in findings if f["severity"] == HIGH and f["category"] == "Gizli bilgi"}
    target_full = os.path.abspath(target)
    added, left = 0, []
    with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED) as archive:
        for folder, dirs, files in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                full = os.path.join(folder, name)
                rel = os.path.relpath(full, path).replace(os.sep, "/")
                if os.path.abspath(full) == target_full or os.path.islink(full):
                    continue
                if is_sensitive(name) or rel in bad:
                    left.append(rel)
                    continue
                archive.write(full, rel)
                added += 1
    return added, left


def report_html(findings, total, grade, count, project):
    color = {"A": "#35c46a", "B": "#8fd14f", "C": "#f2c20f", "D": "#f08a3c", "F": "#e5484d"}[grade]
    badge = {HIGH: "#e5484d", MEDIUM: "#f2a20f", LOW: "#4a90d9"}
    e = html.escape
    cards = "".join(
        f'<article style="--c:{badge[f["severity"]]}"><b>{f["severity"]}</b><h3>{e(f["title"])}</h3>'
        f'<code>{e(f["file"])}{":" + str(f["line"]) if f["line"] else ""}</code><p>{e(f["fix"])}</p><small>{e(f["category"])}</small></article>'
        for f in findings) or "<p>Bilinen kalıplarla eşleşen bir şey bulunmadı.</p>"
    stats = "".join(f'<div style="--c:{badge[s]}"><strong>{sum(f["severity"] == s for f in findings)}</strong>{s}</div>' for s in (HIGH, MEDIUM, LOW))
    return f"""<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PreFlight raporu</title><style>
body{{margin:0;background:#12161c;color:#eee;font:16px/1.5 system-ui,sans-serif}}main{{max-width:980px;margin:auto;padding:32px}}
header{{display:flex;gap:32px;align-items:center;flex-wrap:wrap}}.ring{{width:160px;height:160px;border-radius:50%;display:grid;place-items:center;
background:conic-gradient({color} {total}%,#2a313b 0)}}.ring span{{width:128px;height:128px;border-radius:50%;background:#12161c;display:grid;place-items:center;font-size:56px;font-weight:800;color:{color}}}
.stats{{display:flex;gap:12px;margin:24px 0}}.stats div{{flex:1;background:#1c222b;border-top:4px solid var(--c);border-radius:10px;padding:12px;text-align:center}}
.stats strong{{display:block;font-size:30px}}article{{background:#1c222b;border-left:6px solid var(--c);border-radius:10px;padding:14px 18px;margin:12px 0}}
article b{{color:var(--c);font-size:13px}}h3{{margin:4px 0}}code{{color:#9fd3ff;word-break:break-all}}small{{color:#8b95a3}}
</style><main><header><div class="ring"><span>{grade}</span></div><div><h1>PreFlight</h1>
<p>{e(project)} · {count} dosya · puan {total}/100<br>{datetime.date.today():%d.%m.%Y}</p></div></header>
<div class="stats">{stats}</div>{cards}<p><small>Kalıp taramasıdır; temiz sonuç, projenin güvenli olduğunu kanıtlamaz.</small></p></main></html>"""


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Yayın öncesi güvenlik kontrolü")
    parser.add_argument("path", help="proje klasörü ya da .zip")
    parser.add_argument("--html", help="görsel rapor yaz (yeni dosya)")
    parser.add_argument("--gecmis", action="store_true", help="git geçmişini de tara")
    parser.add_argument("--paketle", help="hassas dosyaları dışarıda bırakan zip üret (yeni dosya)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if not (os.path.isdir(args.path) or zipfile.is_zipfile(args.path)):
        parser.error("klasör ya da .zip bulunamadı")
    for target in (args.html, args.paketle):
        if target and os.path.exists(target):
            parser.error(f"{target} zaten var, üzerine yazılmadı")
    if args.paketle and not os.path.isdir(args.path):
        parser.error("--paketle yalnızca klasör için")

    findings, count = scan(args.path)
    if args.gecmis:
        history = scan_history(args.path) if os.path.isdir(args.path) else None
        if history is None:
            print("Git geçmişi taranamadı (git deposu değil ya da git yok).", file=sys.stderr)
        else:
            findings = history + findings
    total, grade = score(findings)
    if args.json:
        print(json.dumps(dict(score=total, grade=grade, files=count, findings=findings), ensure_ascii=False, indent=1))
    else:
        for f in findings:
            print(f'[{f["severity"]}] {f["file"]}{":" + str(f["line"]) if f["line"] else ""}  {f["title"]}')
        high, medium, low = (sum(f["severity"] == s for f in findings) for s in (HIGH, MEDIUM, LOW))
        print(f"\nNot: {grade} ({total}/100) · {count} dosya · {high} yüksek, {medium} orta, {low} düşük")
    if args.html:
        with open(args.html, "x", encoding="utf-8") as handle:
            handle.write(report_html(findings, total, grade, count, os.path.basename(os.path.abspath(args.path))))
        print(f"Rapor: {args.html}", file=sys.stderr)
    if args.paketle:
        added, left = package(args.path, args.paketle, findings)
        print(f"Paket: {args.paketle} · {added} dosya eklendi, dışarıda bırakılan: {', '.join(left) or 'yok'}", file=sys.stderr)
    sys.exit(1 if any(f["severity"] == HIGH for f in findings) else 0)


if __name__ == "__main__":
    main()
