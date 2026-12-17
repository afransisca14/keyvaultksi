import hashlib
import hmac
import json
import os
import secrets
import socket
import time
import html
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
import base64
import qrcode
from streamlit import form
from classical.vigenere_cipher import crack_vigenere, estimate_key_length, vigenere_encrypt, select_key_length
from modern.password_vault import SecurePasswordVault, VaultSecurityError

BIND_HOST = "0.0.0.0"
PORT = 8765
DB_PATH = "demo_vault_users.json"
PENDING_OTPS: dict[str, dict[str, Any]] = {}


def _get_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


PUBLIC_HOST = _get_lan_ip()


def _load_env_file() -> None:
    env_path = Path(".env")
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


def _create_vault() -> tuple[SecurePasswordVault, str]:
    _load_env_file()
    pepper_env = os.environ.get("VAULT_PEPPER_KEY", "").strip()
    aes_env = os.environ.get("VAULT_AES_KEY", "").strip()
    if pepper_env and aes_env:
        try:
            pepper = (
                bytes.fromhex(pepper_env)
                if len(pepper_env) == 64 and all(c in "0123456789abcdefABCDEF" for c in pepper_env)
                else pepper_env.encode("utf-8")
            )
            aes_key = (
                bytes.fromhex(aes_env)
                if len(aes_env) == 64 and all(c in "0123456789abcdefABCDEF" for c in aes_env)
                else hashlib.sha256(aes_env.encode("utf-8")).digest()
            )
            vault = SecurePasswordVault(db_path=DB_PATH, pepper_key=pepper, aes_key=aes_key)
            return vault, "Variabel Lingkungan (.env)"
        except Exception:
            pass
    vault = SecurePasswordVault(
        db_path=DB_PATH,
        pepper_key=os.urandom(32),
        aes_key=os.urandom(32),
    )
    return vault, "Kunci Sesi Acak di Memori (os.urandom)"


VAULT, KEY_SOURCE = _create_vault()


def _read_users_json() -> dict[str, Any]:
    p = Path(DB_PATH)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            if "users" in data and isinstance(data["users"], dict):
                return data["users"]
            return data
        return {}
    except Exception:
        return {}


def _write_users_json(users_map: dict[str, Any]) -> None:
    p = Path(DB_PATH)
    if p.exists():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and "users" in raw and isinstance(raw["users"], dict):
                raw["users"] = users_map
                p.write_text(json.dumps(raw, indent=2), encoding="utf-8")
                return
        except Exception:
            pass
    p.write_text(json.dumps(users_map, indent=2), encoding="utf-8")


def _extract_crypto_preview(rec: dict[str, Any]) -> str:
    if isinstance(rec, dict) and rec:
        return "AES-256-GCM + Pepper"
    return "Tersimpan di JSON"


def _render_qr_svg(payload: str) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M, # type: ignore
        box_size=4,
        border=3,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    cell = 5
    total = len(matrix) * cell
    rects = [
        f'<rect x="{c * cell}" y="{r * cell}" width="{cell}" height="{cell}" fill="#0f172a"/>'
        for r, row in enumerate(matrix)
        for c, val in enumerate(row)
        if val
    ]
    return (
        f'<svg width="144" height="144" viewBox="0 0 {total} {total}" '
        f'style="background:#ffffff;border-radius:10px;display:block;margin:0 auto;padding:4px;">'
        + "".join(rects)
        + "</svg>"
    )


def _otp_mobile_page(username: str, code: str, expires_in: int, is_active: bool = True) -> str:
    if not is_active:
        return """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>KeyVault Authenticator</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b132b;
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .box {
      width: 100%;
      max-width: 380px;
      background: #132043;
      border: 1px solid #294172;
      border-radius: 16px;
      padding: 24px;
      text-align: center;
    }
    .tag {
      display: inline-block;
      background: #334155;
      color: #e2e8f0;
      font-size: 11px;
      font-weight: 700;
      padding: 4px 10px;
      border-radius: 999px;
      margin-bottom: 10px;
    }
    h1 { margin: 0 0 8px; font-size: 19px; }
    p { margin: 0; font-size: 13px; color: #cbd5e1; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="box">
    <div class="tag">KEYVAULT AUTHENTICATOR</div>
    <h1>Belum Ada Kode OTP Aktif</h1>
    <p>Masuk atau daftar akun di layar utama terlebih dahulu untuk memunculkan kode 6 digit.</p>
  </div>
</body>
</html>
"""

    safe_user = urllib.parse.quote(username)
    safe_code = urllib.parse.quote(code)
    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>KeyVault OTP — {html.escape(username)}</title>  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b132b;
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }}
    .box {{
      width: 100%;
      max-width: 380px;
      background: #132043;
      border: 1px solid #294172;
      border-radius: 16px;
      padding: 24px;
      text-align: center;
    }}
    .tag {{
      display: inline-block;
      background: #1d4ed8;
      color: #ffffff;
      font-size: 11px;
      font-weight: 700;
      padding: 4px 10px;
      border-radius: 999px;
      margin-bottom: 10px;
    }}
    h1 {{
      margin: 0 0 6px;
      font-size: 20px;
    }}
    p {{
      margin: 0 0 16px;
      font-size: 13px;
      color: #cbd5e1;
    }}
    .otp-code {{
      background: #0b132b;
      border: 1px solid #3b82f6;
      border-radius: 12px;
      padding: 16px 12px;
      font-size: 32px;
      font-weight: 800;
      letter-spacing: 8px;
      color: #60a5fa;
      user-select: all;
      margin-bottom: 14px;
    }}
    button {{
      width: 100%;
      padding: 12px;
      border: none;
      border-radius: 10px;
      background: #2563eb;
      color: #ffffff;
      font-size: 14px;
      font-weight: 700;
      cursor: pointer;
    }}
    .note {{
      margin-top: 14px;
      font-size: 12px;
      color: #94a3b8;
    }}
  </style>
</head>
<body>
  <div class="box">
    <div class="tag">KEYVAULT AUTHENTICATOR</div>
    <h1>Kode OTP 6 Digit</h1>
    <p>Akun: <strong>{html.escape(username)}</strong> &middot; Berlaku ~{max(0, expires_in)} dtk</p>    <div id="otpVal" class="otp-code">{code}</div>
    <button type="button" onclick="copyOtp()">Salin Kode (Tempel ke Notes HP)</button>
    <div id="copiedMsg" class="note">Kode siap disalin ke Notes HP atau dimasukkan di layar utama. (u={safe_user}&amp;c={safe_code})</div>
  </div>
  <script>
    function copyOtp() {{
      const txt = document.getElementById("otpVal").textContent.trim();
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(txt).then(() => {{
          document.getElementById("copiedMsg").textContent = "Tersalin: " + txt + " — tempel ke Notes HP!";
        }}).catch(() => {{}});
      }}
    }}
  </script>
</body>
</html>
"""


def _html_page(
    active_tab: str = "portal",
    step_num: int = 1,
    username_val: str = "",
    password_val: str = "",
    status_msg: str = "",
    status_type: str = "info",
    crypto_log: str = "",
    logged_in_user: str = "",
    active_device_code: str = "",
    vigenere_plain: str = "SISTEM PENYIMPANAN KATA SANDI MODERN MELINDUNGI DATA KREDENSIAL PENGGUNA MENGGUNAKAN STANDAR KRIPTOGRAFI KUAT SEPERTI ALGORITMA ARGON2ID SERTA ENKRIPSI TERAUTENTIKASI UNTUK MENCEGAH KEBOCORAN DATA RAHASIA PADA JARINGAN PERUSAHAAN DAN MENJAMIN KEUTUHAN INFORMASI SETIAP AKUN TERDAFTAR DI DALAM BASIS DATA APLIKASI",
    vigenere_key: str = "KUNCISANDI",
    vigenere_cipher: str = "",
    vigenere_analysis: str = "",
    tamper_user: str = "",
    tamper_output: str = "",
) -> str:
    users_data = _read_users_json()
    user_list = sorted(users_data.keys())

    esc_user = html.escape(username_val)
    esc_pass = html.escape(password_val)
    esc_logged = html.escape(logged_in_user)
    esc_status = html.escape(status_msg)
    esc_log = html.escape(crypto_log)
    esc_vplain = html.escape(vigenere_plain)
    esc_vkey = html.escape(vigenere_key)
    esc_vcipher = html.escape(vigenere_cipher)
    esc_vanalysis = html.escape(vigenere_analysis)
    esc_tamper = html.escape(tamper_output)
    step1_cls = "step-pill active" if step_num == 1 else ("step-pill done" if step_num > 1 else "step-pill")
    step2_cls = "step-pill active" if step_num == 2 else ("step-pill done" if step_num > 2 else "step-pill")
    step3_cls = "step-pill active" if step_num == 3 else "step-pill"

    if active_device_code:
        qr_url = f"http://{PUBLIC_HOST}:{PORT}/o?c={active_device_code}"
    else:
        qr_url = f"http://{PUBLIC_HOST}:{PORT}/o"

    qr_svg = _render_qr_svg(qr_url)

    if step_num == 2 and active_device_code:
        device_badge = '<span class="dev-badge active">OTP Aktif</span>'
        device_desc = f"Scan QR dengan HP untuk melihat 6 kode OTP akun <strong>{username_val}</strong>:"
        code_box = '<div class="code-display pending-code">MENUNGGU 6 KODE</div>'
        device_hint = 'Scan QR dengan kamera HP lalu ketik 6 kode OTP-nya di form kiri.'
    elif step_num == 3 and logged_in_user:
        device_badge = '<span class="dev-badge verified">Terverifikasi</span>'
        device_desc = f"OTP &amp; sesi terverifikasi untuk akun <strong>{logged_in_user}</strong>."
        code_box = '<div class="code-display verified-code">TERVERIFIKASI</div>'
        device_hint = "Verifikasi 6 kode OTP & autentikasi brankas berhasil."
    else:
        device_badge = '<span class="dev-badge">Belum Terverifikasi</span>'
        device_desc = "Masukkan username &amp; sandi (atau daftar akun) untuk memunculkan QR &amp; 6 kode OTP."
        code_box = '<div class="code-display">BELUM AKTIF</div>'
        device_hint = "6 kode OTP random terbit setiap kali masuk atau daftar akun."

    alert_html = f'<div class="alert alert-{status_type}">{status_msg}</div>' if status_msg else ""

    log_details_html = ""
    if crypto_log:
        log_details_html = f"""
        <details class="tech-log" open>
          <summary>Lihat Log Kriptografi (Argon2id &amp; AES-256-GCM)</summary>
          <pre>{crypto_log}</pre>
        </details>
        """

    if step_num == 3 and logged_in_user:
        rec = users_data.get(logged_in_user, {})
        crypto_preview = _extract_crypto_preview(rec)
        left_card_html = f"""
        <div class="card">
          <div class="success-banner">VERIFIKASI BERHASIL</div>
          <h2>Selamat Datang, {logged_in_user}!</h2>
          <p class="sub">6 kode OTP telah diverifikasi dan sesi brankas aktif dengan Argon2id + HMAC-SHA256 Pepper + AES-256-GCM.</p>
          <div class="info-grid">
            <div class="info-item"><span>Username</span><strong>{logged_in_user}</strong></div>
            <div class="info-item"><span>Status Verifikasi</span><strong>Verifikasi Berhasil</strong></div>
            <div class="info-item"><span>KDF &amp; AEAD</span><strong>Argon2id + AES-256-GCM</strong></div>
            <div class="info-item"><span>Proteksi Record</span><strong>{crypto_preview}</strong></div>
          </div>
          {alert_html}
          <form method="post" action="/logout">
            <button type="submit" class="btn-secondary">Keluar / Uji Masuk Lagi</button>
          </form>
          {log_details_html}
        </div>
        """
    elif step_num == 2:
        left_card_html = f"""
        <div class="card">
          <h2>Masukkan 6 Kode OTP</h2>
          <p class="sub">Scan QR di panel <strong>Perangkat Kedua</strong> dengan HP untuk melihat 6 kode OTP random akun <strong>{username_val}</strong>, lalu ketik di bawah.</p>
          {alert_html}
          <form method="post" action="/verify-device">
            <input type="hidden" name="username" value="{username_val}" />
            <label for="device_code">6 Kode OTP Random</label>
            <input id="device_code" name="device_code" type="text" maxlength="6" placeholder="Ketik 6 digit kode OTP dari HP" autocomplete="off" required />
            <button type="submit" class="btn-primary">Verifikasi 6 Kode OTP</button>
          </form>
          <form method="post" action="/reset-flow" style="margin-top:10px;">
            <button type="submit" class="btn-link">Kembali ke Halaman Masuk / Daftar</button>
          </form>
          {log_details_html}
        </div>
        """
    else:
        left_card_html = f"""
        <div class="card">
          <h2>Masuk ke Akun</h2>
          <p class="sub">Ketik username dan kata sandi. Setelah sandi valid, sistem akan meminta 6 kode OTP dari scan QR.</p>
          {alert_html}
          <form method="post" action="/login">
            <label for="login_username">Username</label>
            <input id="login_username" name="username" type="text" value="{username_val}" placeholder="audrey" required />

            <label for="login_password">Kata Sandi</label>
            <div class="pw-wrap">
              <input id="login_password" name="password" type="password" value="{password_val}" placeholder="Masukkan kata sandi" required />
              <button type="button" class="pw-toggle" onclick="togglePw('login_password', this)">Tampil</button>
            </div>

            <button type="submit" class="btn-primary">Masuk &amp; Minta 6 Kode OTP</button>
          </form>

          <div class="divider"><span>Belum punya akun?</span></div>

          <form method="post" action="/register">
            <label for="reg_username">Daftar Username Baru</label>
            <input id="reg_username" name="username" type="text" value="{username_val}" placeholder="audrey" required />

            <label for="reg_password">Buat Kata Sandi (min. 8 karakter)</label>
            <div class="pw-wrap">
              <input id="reg_password" name="password" type="password" value="{password_val}" placeholder="Minimal 8 karakter" required />
              <button type="button" class="pw-toggle" onclick="togglePw('reg_password', this)">Tampil</button>
            </div>

            <button type="submit" class="btn-secondary">Daftar Akun Baru</button>
          </form>
          {log_details_html}
        </div>
        """

    user_options = "".join(f'<option value="{html.escape(u)}" {"selected" if u == tamper_user else ""}>{html.escape(u)}</option>' for u in user_list)
    if not user_options:
        user_options = '<option value="">Belum ada akun terdaftar (daftar dulu di Portal Akun)</option>'

    lab_html = f"""
    <div class="lab-grid">
      <div class="card">
        <h2>Cipher Klasik &amp; Kriptanalisis Vigenère</h2>
        <p class="sub">Enkripsi Vigenère serta estimasi panjang kunci (Index of Coincidence) dan pemecahan analisis frekuensi.</p>
        <form method="post" action="/vigenere">
          <label for="vig_plain">Plaintext</label>
          <input id="vig_plain" name="plaintext" type="text" value="{vigenere_plain}" required />

          <label for="vig_key">Kunci (Huruf A-Z)</label>
          <input id="vig_key" name="key" type="text" value="{vigenere_key}" required />

          <div class="btn-row">
            <button type="submit" name="mode" value="encrypt" class="btn-primary">Enkripsi Vigenère</button>
            <button type="submit" name="mode" value="crack" class="btn-secondary">Uji Kriptanalisis</button>
          </div>
        </form>
        {"<div class='result-box'><strong>Ciphertext:</strong><br/><code>" + vigenere_cipher + "</code></div>" if vigenere_cipher else ""}
        {"<div class='result-box'><pre>" + vigenere_analysis + "</pre></div>" if vigenere_analysis else ""}
      </div>

      <div class="card">
        <h2>Uji Anti-Manipulasi Data (AES-256-GCM)</h2>
        <p class="sub">Simulasi perubahan byte pada record tersimpan untuk menguji validitas authentication tag AEAD.</p>
        <form method="post" action="/tamper">
          <label for="tamper_user">Pilih Akun Tersimpan</label>
          <select id="tamper_user" name="username">{user_options}</select>
          <button type="submit" class="btn-danger">Ubah Byte &amp; Uji Deteksi</button>
        </form>
        {"<div class='result-box'><pre>" + tamper_output + "</pre></div>" if tamper_output else ""}
      </div>
    </div>
    """

    portal_html = f"""
    <div class="stepper">
      <div class="{step1_cls}"><span class="num">1</span> Masuk / Daftar</div>
      <div class="{step2_cls}"><span class="num">2</span> Input 6 Kode OTP</div>
      <div class="{step3_cls}"><span class="num">3</span> Verifikasi Berhasil</div>
    </div>

    <div class="portal-grid">
      {left_card_html}
      <div class="device-card">
        <div class="device-top">
          <div>
            <div class="device-title">Perangkat Kedua</div>
            <div class="device-sub">(Authenticator)</div>
          </div>
          {device_badge}
        </div>
        <p class="device-desc">{device_desc}</p>
        <div class="qr-box">{qr_svg}</div>
        {code_box}
        <p class="device-hint">{device_hint}</p>
      </div>
    </div>
    """

    body_content = lab_html if active_tab == "lab" else portal_html

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>KeyVault — Kelompok 10</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f4f7fb;
      color: #0f172a;
    }}
    .topbar {{
      background: #ffffff;
      border-bottom: 1px solid #e2e8f0;
      padding: 14px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      font-size: 17px;
    }}
    .badge-group {{
      background: #dbeafe;
      color: #1d4ed8;
      font-size: 12px;
      font-weight: 600;
      padding: 3px 9px;
      border-radius: 999px;
    }}
    .nav-tabs {{
      display: flex;
      gap: 8px;
    }}
    .tab-btn {{
      border: 1px solid #cbd5e1;
      background: #ffffff;
      color: #334155;
      padding: 8px 14px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }}
    .tab-btn.active {{
      background: #0f172a;
      color: #ffffff;
      border-color: #0f172a;
    }}
    .container {{
      max-width: 980px;
      margin: 24px auto;
      padding: 0 20px 36px;
    }}
    .stepper {{
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
      margin-bottom: 22px;
    }}
    .step-pill {{
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 999px;
      padding: 10px 16px;
      font-size: 13px;
      font-weight: 600;
      color: #64748b;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
    }}
    .step-pill .num {{
      width: 22px;
      height: 22px;
      border-radius: 50%;
      background: #e2e8f0;
      color: #334155;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 12px;
    }}
    .step-pill.active {{
      border-color: #2563eb;
      color: #1d4ed8;
      background: #eff6ff;
    }}
    .step-pill.active .num {{
      background: #2563eb;
      color: #ffffff;
    }}
    .step-pill.done {{
      border-color: #16a34a;
      color: #15803d;
      background: #f0fdf4;
    }}
    .step-pill.done .num {{
      background: #16a34a;
      color: #ffffff;
    }}
    .portal-grid {{
      display: grid;
      grid-template-columns: 1.35fr 0.85fr;
      gap: 22px;
      align-items: start;
    }}
    .lab-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 22px;
      align-items: start;
    }}
    .card {{
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 14px;
      padding: 24px;
      box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
    }}
    .success-banner {{
      display: inline-block;
      background: #dcfce7;
      color: #15803d;
      font-size: 11px;
      font-weight: 800;
      letter-spacing: 0.6px;
      padding: 4px 10px;
      border-radius: 999px;
      margin-bottom: 10px;
    }}
    h2 {{
      margin: 0 0 6px;
      font-size: 20px;
    }}
    .sub {{
      margin: 0 0 18px;
      color: #64748b;
      font-size: 13px;
      line-height: 1.5;
    }}
    label {{
      display: block;
      font-size: 13px;
      font-weight: 600;
      margin: 12px 0 6px;
      color: #1e293b;
    }}
    input, select {{
      width: 100%;
      padding: 10px 12px;
      border: 1px solid #cbd5e1;
      border-radius: 8px;
      font-size: 14px;
      background: #ffffff;
      color: #0f172a;
    }}
    .pw-wrap {{
      display: flex;
      gap: 8px;
    }}
    .pw-toggle {{
      border: 1px solid #cbd5e1;
      background: #f8fafc;
      color: #0f172a;
      border-radius: 8px;
      padding: 0 12px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    button {{
      font-family: inherit;
    }}
    .btn-primary {{
      width: 100%;
      margin-top: 16px;
      padding: 11px 16px;
      border: none;
      border-radius: 8px;
      background: #2563eb;
      color: #ffffff;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
    }}
    .btn-secondary {{
      width: 100%;
      margin-top: 10px;
      padding: 10px 16px;
      border: 1px solid #cbd5e1;
      border-radius: 8px;
      background: #f8fafc;
      color: #0f172a;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
    }}
    .btn-danger {{
      width: 100%;
      margin-top: 14px;
      padding: 10px 16px;
      border: none;
      border-radius: 8px;
      background: #dc2626;
      color: #ffffff;
      font-weight: 600;
      font-size: 14px;
      cursor: pointer;
    }}
    .btn-link {{
      background: none;
      border: none;
      color: #2563eb;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      padding: 0;
    }}
    .btn-row {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }}
    .divider {{
      margin: 18px 0 6px;
      text-align: center;
      font-size: 12px;
      color: #64748b;
      border-top: 1px solid #e2e8f0;
      padding-top: 12px;
    }}
    .device-card {{
      background: #0b132b;
      color: #f8fafc;
      border-radius: 16px;
      padding: 22px;
      box-shadow: 0 8px 24px rgba(11, 19, 43, 0.18);
    }}
    .device-top {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
    }}
    .device-title {{
      font-weight: 700;
      font-size: 15px;
    }}
    .device-sub {{
      font-size: 12px;
      color: #94a3b8;
    }}
    .dev-badge {{
      font-size: 11px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
      background: #1e293b;
      color: #cbd5e1;
    }}
    .dev-badge.active {{
      background: #1d4ed8;
      color: #ffffff;
    }}
    .dev-badge.verified {{
      background: #15803d;
      color: #ffffff;
    }}
    .device-desc {{
      font-size: 13px;
      color: #cbd5e1;
      line-height: 1.5;
      margin: 14px 0;
    }}
    .qr-box {{
      margin: 14px auto;
      text-align: center;
    }}
    .code-display {{
      margin: 14px auto;
      padding: 10px 14px;
      border-radius: 10px;
      background: #132043;
      border: 1px solid #294172;
      text-align: center;
      font-size: 14px;
      font-weight: 700;
      letter-spacing: 1.5px;
      color: #94a3b8;
    }}
    .pending-code {{
      color: #fbbf24;
      border-color: #92400e;
    }}
    .verified-code {{
      color: #4ade80;
      border-color: #166534;
    }}
    .device-hint {{
      font-size: 12px;
      color: #94a3b8;
      text-align: center;
      line-height: 1.5;
      margin: 10px 0 0;
      word-break: break-all;
    }}
    .device-hint code {{
      color: #cbd5e1;
    }}
    .alert {{
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 13px;
      line-height: 1.45;
    }}
    .alert-info {{ background: #eff6ff; color: #1e40af; border: 1px solid #bfdbfe; }}
    .alert-success {{ background: #f0fdf4; color: #166534; border: 1px solid #bbf7d0; }}
    .alert-error {{ background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }}
    .tech-log {{
      margin-top: 16px;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 12px;
      background: #f8fafc;
    }}
    .tech-log summary {{
      cursor: pointer;
      font-size: 12px;
      font-weight: 600;
      color: #334155;
    }}
    pre {{
      margin: 10px 0 0;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 12px;
      color: #0f172a;
      background: #f1f5f9;
      padding: 10px;
      border-radius: 8px;
    }}
    .result-box {{
      margin-top: 14px;
      padding: 12px;
      border-radius: 8px;
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      font-size: 13px;
    }}
    .result-box code, .result-box pre {{
  white-space: pre-wrap;
  word-break: break-all;
    }}
    .info-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-bottom: 14px;
    }}
    .info-item {{
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 10px 12px;
    }}
    .info-item span {{
      display: block;
      font-size: 11px;
      color: #64748b;
    }}
    .info-item strong {{
      font-size: 13px;
      color: #0f172a;
    }}
    .footer-meta {{
      margin-top: 16px;
      font-size: 12px;
      color: #64748b;
    }}
    @media (max-width: 820px) {{
      .portal-grid, .lab-grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <div class="topbar">
    <div class="brand">
      <span>KeyVault</span>
      <span class="badge-group">Kelompok 10</span>
    </div>
    <form method="post" action="/switch-tab" class="nav-tabs">
      <button type="submit" name="tab" value="portal" class="tab-btn {"active" if active_tab != "lab" else ""}">Portal Akun</button>
      <button type="submit" name="tab" value="lab" class="tab-btn {"active" if active_tab == "lab" else ""}">Uji Keamanan &amp; Vigenère</button>
    </form>
  </div>

  <div class="container">
    {body_content}
    <div class="footer-meta">Sumber Kunci: {KEY_SOURCE} &middot; File: {DB_PATH} &middot; Host LAN: {PUBLIC_HOST}:{PORT}</div>
  </div>

  <script>
    function togglePw(id, btn) {{
      const el = document.getElementById(id);
      if (!el) return;
      if (el.type === "password") {{
        el.type = "text";
        btn.textContent = "Sembunyi";
      }} else {{
        el.type = "password";
        btn.textContent = "Tampil";
      }}
    }}
  </script>
</body>
</html>
"""


class KeyVaultHandler(BaseHTTPRequestHandler):
    def _send_html(self, html: str, code: int = 200) -> None:
        raw = html.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except (ConnectionResetError, BrokenPipeError):
            return

    def _parse_post(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed = urllib.parse.parse_qs(body, keep_blank_values=True)
        return {k: v[0] for k, v in parsed.items()}

    def _issue_otp(self, username: str) -> str:
        code = f"{secrets.randbelow(1_000_000):06d}"
        PENDING_OTPS[username] = {
            "code": code,
            "expires_at": time.time() + 300.0,
            "verified": False,
        }
        return code

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/o", "/otp"):
            qs = urllib.parse.parse_qs(parsed.query)
            code = ""
            if "c" in qs and qs["c"]:
                code = qs["c"][0]
            elif parsed.query and len(parsed.query) == 6 and parsed.query.isdigit():
                code = parsed.query

            matched_user = ""
            expires_in = 300
            now = time.time()
            for u, info in PENDING_OTPS.items():
                if str(info.get("code", "")) == code and not info.get("verified"):
                    matched_user = u
                    expires_in = int(float(info.get("expires_at", now)) - now)
                    break

            if not code or not matched_user:
                self._send_html(_otp_mobile_page("", "", 0, is_active=False))
                return
            self._send_html(_otp_mobile_page(matched_user, code, expires_in, is_active=True))
            return

        self._send_html(_html_page())

    def do_POST(self) -> None:
        form = self._parse_post()
        path = self.path

        if "username" in form:
            form["username"] = re.sub(r"[^A-Za-z0-9_.-]", "", form["username"])

        if path == "/switch-tab":
            tab = form.get("tab", "portal")
            self._send_html(_html_page(active_tab=tab))
            return

        if path == "/reset-flow":
            self._send_html(_html_page(active_tab="portal", step_num=1))
            return

        if path == "/logout":
            self._send_html(
                _html_page(
                    active_tab="portal",
                    step_num=1,
                    status_msg="Sesi keluar. Silakan masuk kembali untuk verifikasi 6 kode OTP baru.",
                    status_type="info",
                )
            )
            return

        if path == "/register":
            username = form.get("username", "").strip()
            password = form.get("password", "")
            if len(username) < 3 or len(password) < 8:
                self._send_html(
                    _html_page(
                        step_num=1,
                        username_val=username,
                        status_msg="Username minimal 3 karakter dan kata sandi minimal 8 karakter.",
                        status_type="error",
                    )
                )
                return

            t0 = time.perf_counter()
            try:
                record = VAULT.register_user(username, password)
            except Exception as exc:
                self._send_html(
                    _html_page(
                        step_num=1,
                        username_val=username,
                        status_msg=f"Registrasi gagal: {exc}",
                        status_type="error",
                    )
                )
                return
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            code = self._issue_otp(username)
            rec_dict = record if isinstance(record, dict) else {}
            log_txt = (
                f"Operasi: Registrasi + Argon2id + AES-256-GCM ({elapsed_ms:.2f} ms)\n"
                f"Username: {username}\n"
                f"Field Record: {', '.join(rec_dict.keys()) if rec_dict else 'tersimpan'}"
            )
            self._send_html(
                _html_page(
                    step_num=2,
                    username_val=username,
                    active_device_code=code,
                    status_msg="Akun terdaftar. Scan QR di HP untuk melihat 6 kode OTP random, lalu ketik di form.",
                    status_type="info",
                    crypto_log=log_txt,
                )
            )
            return

        if path == "/login":
            username = form.get("username", "").strip()
            password = form.get("password", "")

            t0 = time.perf_counter()
            try:
                ok, login_msg = VAULT.verify_login(username, password)
            except VaultSecurityError as exc:
                self._send_html(
                    _html_page(
                        step_num=1,
                        username_val=username,
                        status_msg=str(exc),
                        status_type="error",
                    )
                )
                return
            except Exception as exc:
                self._send_html(
                    _html_page(
                        step_num=1,
                        username_val=username,
                        status_msg=f"Terjadi kesalahan verifikasi: {exc}",
                        status_type="error",
                    )
                )
                return
            elapsed_ms = max((time.perf_counter() - t0) * 1000.0, 0.05)

            if not ok:
                self._send_html(
                    _html_page(
                        step_num=1,
                        username_val=username,
                        status_msg=login_msg or "Username atau kata sandi salah.",
                        status_type="error",
                    )
                )
                return

            code = self._issue_otp(username)
            log_txt = (
                f"Operasi: Verifikasi Sandi Argon2id + AES-256-GCM ({elapsed_ms:.2f} ms)\n"
                f"Username: {username}\n"
                f"Tahap Berikutnya: Input 6 Kode OTP dari Scan QR"
            )
            self._send_html(
                _html_page(
                    step_num=2,
                    username_val=username,
                    active_device_code=code,
                    status_msg="Sandi valid! Scan QR memakai HP untuk mengambil 6 kode OTP random, lalu masukkan di bawah.",
                    status_type="info",
                    crypto_log=log_txt,
                )
            )
            return

        if path == "/verify-device":
            username = form.get("username", "").strip()
            input_code = form.get("device_code", "").strip()
            pending = PENDING_OTPS.get(username)

            if not pending:
                self._send_html(
                    _html_page(
                        step_num=1,
                        username_val=username,
                        status_msg="Sesi kode OTP tidak ditemukan. Silakan masuk kembali.",
                        status_type="error",
                    )
                )
                return

            if time.time() > float(pending.get("expires_at", 0.0)):
                PENDING_OTPS.pop(username, None)
                self._send_html(
                    _html_page(
                        step_num=1,
                        username_val=username,
                        status_msg="Kode OTP kedaluwarsa. Silakan masuk kembali untuk kode baru.",
                        status_type="error",
                    )
                )
                return

            if not hmac.compare_digest(input_code, str(pending.get("code", ""))):
                self._send_html(
                    _html_page(
                        step_num=2,
                        username_val=username,
                        active_device_code=str(pending.get("code", "")),
                        status_msg="6 kode OTP tidak cocok! Periksa kembali kode yang muncul di HP setelah scan QR.",
                        status_type="error",
                    )
                )
                return

            PENDING_OTPS.pop(username, None)
            log_txt = (
                f"Operasi: Verifikasi 6 Kode OTP + Sesi Brankas\n"
                f"Username: {username}\n"
                f"Status OTP: VALID & TERVERIFIKASI"
            )
            self._send_html(
                _html_page(
                    step_num=3,
                    username_val=username,
                    logged_in_user=username,
                    status_msg="Verifikasi berhasil! 6 kode OTP cocok dan sesi brankas aktif.",
                    status_type="success",
                    crypto_log=log_txt,
                )
            )
            return

        if path == "/vigenere":
            plain = form.get("plaintext", "")
            key = form.get("key", "")
            mode = form.get("mode", "encrypt")
            cipher = ""
            analysis = ""
            try:
                cipher = vigenere_encrypt(plain, key)
                if mode == "crack":
                    candidates = estimate_key_length(cipher, max_len=12)
                    best_len = select_key_length(candidates) if candidates else max(1, len(key))
                    res = crack_vigenere(cipher, best_len)
                    if isinstance(res, tuple) and len(res) >= 2:
                        guessed_key, decrypted = res[0], res[1]
                    else:
                        guessed_key, decrypted = str(res), ""
                    analysis = (
                        f"Kandidat Panjang Kunci (IoC): {candidates[:3]}\n"
                        f"Perkiraan Kunci: {guessed_key}\n"
                        f"Hasil Dekripsi: {decrypted}"
                    )
            except Exception as exc:
                analysis = f"Error Vigenere: {exc}"
            self._send_html(
                _html_page(
                    active_tab="lab",
                    vigenere_plain=plain,
                    vigenere_key=key,
                    vigenere_cipher=cipher,
                    vigenere_analysis=analysis,
                )
            )
            return

        if path == "/tamper":
            target_user = form.get("username", "").strip()
            clean_user = target_user.strip().lower()
            users = _read_users_json()
            out = ""
            if not clean_user or clean_user not in users or not isinstance(users[clean_user], dict):
                out = "Pilih akun yang sudah terdaftar terlebih dahulu."
            else:
                rec = users[clean_user]
                mutated_field = None
                for k in ("ciphertext_b64", "ciphertext", "tag_b64", "nonce_b64", "hash"):
                    if isinstance(rec.get(k), str) and len(rec[k]) > 4:
                        raw = bytearray(base64.b64decode(rec[k]))
                        raw[-1] ^= 0x01
                        rec[k] = base64.b64encode(raw).decode()
                        mutated_field = k
                        break
                if not mutated_field:
                    rec["tampered_probe"] = "corrupted"
                    mutated_field = "tampered_probe"
                users[clean_user] = rec
                _write_users_json(users)
                try:
                    ok_check, msg_check = VAULT.verify_login(clean_user, "dummy_check")
                    if not ok_check:
                        out = f"Perubahan pada '{mutated_field}' tidak terdeteksi sebagai VaultSecurityError (hasil: {msg_check})."
                    else:
                        out = f"Peringatan: perubahan pada '{mutated_field}' belum terdeteksi."
                except VaultSecurityError as exc:
                    out = f"Berhasil mendeteksi manipulasi ({mutated_field})! Pesan: {exc}"
                except Exception as exc:
                    out = f"Ditolak saat verifikasi ({mutated_field}): {exc}"

            self._send_html(
                _html_page(
                    active_tab="lab",
                    tamper_user=clean_user,
                    tamper_output=out,
                )
            )
            return

        self._send_html(_html_page(), code=404)

    def log_message(self, format: str, *args: Any) -> None:
        return


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        import sys

        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def main() -> None:
    server = QuietThreadingHTTPServer((BIND_HOST, PORT), KeyVaultHandler)
    print(f"KeyVault berjalan di http://127.0.0.1:{PORT} (LAN: http://{PUBLIC_HOST}:{PORT})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()