import base64
import json
import os
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

from classical.vigenere_cipher import crack_vigenere, estimate_key_length, vigenere_encrypt
from modern.password_vault import SecurePasswordVault, VaultSecurityError

try:
    VAULT = SecurePasswordVault(db_path="demo_vault_users.json")
    KEY_SOURCE = "Variabel Lingkungan (.env)"
except VaultSecurityError:
    VAULT = SecurePasswordVault(
        db_path="demo_vault_users.json",
        pepper_key=os.urandom(32),
        aes_key=os.urandom(32),
    )
    KEY_SOURCE = "Kunci Sesi Acak di Memori (os.urandom)"

HTML_PAGE = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <title>KeyVault KSI — Proyek Kriptografi (Kelompok 10)</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .container {{ max-width: 860px; margin: auto; }}
    h1 {{ font-size: 22px; margin-bottom: 4px; color: #38bdf8; }}
    .sub {{ font-size: 13px; color: #94a3b8; margin-bottom: 20px; }}
    .tabs {{ display: flex; gap: 8px; margin-bottom: 16px; }}
    .tab-btn {{ background: #1e293b; color: #cbd5e1; border: 1px solid #334155; padding: 10px 16px; border-radius: 8px; cursor: pointer; font-weight: 600; }}
    .tab-btn.active {{ background: #0284c7; color: white; border-color: #0284c7; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; display: none; }}
    .card.active {{ display: block; }}
    label {{ display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }}
    input {{ width: 100%; box-sizing: border-box; padding: 10px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; margin-bottom: 14px; font-size: 14px; }}
    button.action {{ background: #10b981; color: #064e3b; font-weight: 700; border: none; padding: 10px 18px; border-radius: 8px; cursor: pointer; margin-right: 8px; }}
    button.secondary {{ background: #3b82f6; color: white; font-weight: 600; border: none; padding: 10px 18px; border-radius: 8px; cursor: pointer; }}
    button.danger {{ background: #ef4444; color: white; font-weight: 600; border: none; padding: 10px 18px; border-radius: 8px; cursor: pointer; }}
    pre {{ background: #020617; border: 1px solid #334155; padding: 14px; border-radius: 8px; font-size: 13px; white-space: pre-wrap; word-break: break-all; color: #a7f3d0; min-height: 120px; margin-top: 16px; }}
  </style>
</head>
<body>
<div class="container">
  <h1>KeyVault KSI — Penyimpanan Kata Sandi Aman & Verifikasi Login</h1>
  <div class="sub">Kelompok 10 | Algoritma: Argon2id + AES-256-GCM | Sumber Kunci: <strong>{KEY_SOURCE}</strong></div>

  <div class="tabs">
    <button class="tab-btn active" onclick="showTab('modern', this)">1. Registrasi & Verifikasi Login</button>
    <button class="tab-btn" onclick="showTab('classic', this)">2. Cipher Klasik & Kriptanalisis</button>
    <button class="tab-btn" onclick="showTab('tamper', this)">3. Uji Tamper Detection</button>
  </div>

  <div id="modern" class="card active">
    <label>Username (Dummy):</label>
    <input id="m_user" placeholder="contoh: audrey_test" />
    <label>Password (minimal 8 karakter):</label>
    <input id="m_pass" type="password" placeholder="Masukkan kata sandi..." />
    <button class="action" onclick="apiCall('/register', {{username: m_user.value, password: m_pass.value}}, 'log_modern')">Daftarkan Akun</button>
    <button class="secondary" onclick="apiCall('/login', {{username: m_user.value, password: m_pass.value}}, 'log_modern')">Verifikasi Login</button>
    <pre id="log_modern">Siap melakukan registrasi atau verifikasi login...</pre>
  </div>

  <div id="classic" class="card">
    <label>Plaintext:</label>
    <input id="c_plain" value="SISTEM KEAMANAN KREDENSIAL HARUS MENGGUNAKAN FUNGSI HASH KUAT DAN VERIFIKASI AMAN" />
    <label>Kunci Vigenere:</label>
    <input id="c_key" value="KUNCI" />
    <button class="secondary" onclick="apiCall('/vigenere', {{plaintext: c_plain.value, key: c_key.value}}, 'log_classic')">Enkripsi & Jalankan Kriptanalisis</button>
    <pre id="log_classic">Klik tombol di atas untuk melihat enkripsi Vigenere dan pemecahan kunci otomatis...</pre>
  </div>

  <div id="tamper" class="card">
    <label>Username Target (yang sudah didaftarkan di Tab 1):</label>
    <input id="t_user" placeholder="contoh: audrey_test" />
    <button class="danger" onclick="apiCall('/tamper', {{username: t_user.value}}, 'log_tamper')">Ubah 1 Byte Ciphertext & Uji Verifikasi</button>
    <pre id="log_tamper">Simulasi manipulasi ciphertext (tampering) tanpa kunci rahasia...</pre>
  </div>
</div>

<script>
function showTab(id, btn) {{
  document.querySelectorAll('.card').forEach(c => c.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}}

async function apiCall(url, payload, logId) {{
  const res = await fetch(url, {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify(payload)
  }});
  const data = await res.json();
  document.getElementById(logId).textContent = data.output;
}}
</script>
</body>
</html>
"""


class VaultHandler(BaseHTTPRequestHandler):
    def _send_json(self, output: str) -> None:
        body = json.dumps({"output": output}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        body = HTML_PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))

        try:
            if self.path == "/register":
                rec = VAULT.register_user(payload["username"], payload["password"])
                self._send_json(
                    f"[REGISTER SUKSES]\n"
                    f"Username     : {rec['username']}\n"
                    f"KDF / Cipher : {rec['kdf']} + {rec['cipher']}\n"
                    f"Nonce (B64)  : {rec['nonce_b64']}\n"
                    f"Cipher (B64) : {rec['ciphertext_b64']}"
                )
            elif self.path == "/login":
                ok, msg = VAULT.verify_login(payload["username"], payload["password"])
                status = "BERHASIL" if ok else "DITOLAK"
                self._send_json(f"[LOGIN {status}]\nUser  : {payload['username']}\nPesan : {msg}")
            elif self.path == "/vigenere":
                ct = vigenere_encrypt(payload["plaintext"], payload["key"])
                top_ic = estimate_key_length(ct, max_len=10)[:3]
                best_len = top_ic[0][0] if top_ic else len(payload["key"])
                guessed_key, recovered = crack_vigenere(ct, best_len)
                self._send_json(
                    f"Ciphertext             : {ct}\n"
                    f"Estimasi Panjang Kunci : {top_ic}\n"
                    f"Kunci Hasil Analisis   : {guessed_key}\n"
                    f"Plaintext Terpulihkan  : {recovered}"
                )
            elif self.path == "/tamper":
                user = payload["username"].strip().lower()
                db = VAULT._load_db()
                if user not in db["users"]:
                    self._send_json("Username tidak ditemukan. Daftarkan dulu di Tab 1.")
                    return
                raw_ct = bytearray(base64.b64decode(db["users"][user]["ciphertext_b64"]))
                raw_ct[0] ^= 0xFF
                tampered_record = dict(db["users"][user])
                tampered_record["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
                VAULT.decrypt_record_hash(user, tampered_record)
        except VaultSecurityError as exc:
            self._send_json(f"[PERINGATAN KEAMANAN — DITOLAK]\n{exc}")
        except Exception as exc:
            self._send_json(f"[ERROR]\n{exc}")

    def log_message(self, format: str, *args: object) -> None:
        pass


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8765), VaultHandler)
    url = "http://127.0.0.1:8765"
    print(f"Aplikasi berjalan di {url} (Tekan Ctrl+C di terminal untuk berhenti)")
    threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    server.serve_forever()