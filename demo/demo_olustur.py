"""Creates a deliberately unsafe sample project to try the skill on: python demo_olustur.py <new folder>

Every key is fake and assembled at run time, so this repository itself holds no key-shaped text.
Do NOT deploy the output.
"""
import os
import sys

if len(sys.argv) != 2:
    sys.exit("Kullanım: python demo_olustur.py <yeni klasör>")
root = sys.argv[1]
if os.path.exists(root):
    sys.exit("Klasör zaten var, dokunulmadı.")

FAKE_AWS = "AK" + "IA" + "Q" * 16
FAKE_AI = "sk-" + "ant-" + "z" * 32
files = {
    "public/index.html": '<!doctype html><title>Pasta Dükkânı</title>\n<img src="http://ornek-site.test/logo.png">\n<div id="yorum"></div><script src="app.js"></script>\n',
    "public/app.js": f'const AI_KEY = "{FAKE_AI}";\nconst yorum = new URLSearchParams(location.search).get("q");\ndocument.getElementById("yorum").innerHTML = yorum;\nlocalStorage.setItem("token", "abc");\n',
    "public/.env": "ADMIN=1\n",
    "server.py": "import os, hashlib, pickle\n\n"
                 f'AWS = "{FAKE_AWS}"\n'
                 'admin_password = "' + "pasta" + '1234"\n\n'
                 'def ara(cur, ad):\n    cur.exe' 'cute("SELECT * FROM urun WHERE ad = \'" + ad + "\'")\n\n'
                 'def yedek(dosya):\n    os.sys' 'tem("tar czf yedek.tgz " + dosya)\n\n'
                 "def ozet(sifre):\n    return hashlib.m" "d5(sifre.encode()).hexdigest()\n\n"
                 "DEB" "UG = True\n",
    "requirements.txt": "flask\nrequests\n",
    "Dockerfile": "FROM python:latest\nCOPY . /app\nCMD python /app/server.py\n",
}
for name, content in files.items():
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "x", encoding="utf-8") as handle:
        handle.write(content)
print("Demo hazır:", root)
