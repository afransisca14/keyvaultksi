import streamlit as st
import hashlib
import base64
import json
import os
import time
import hmac
import secrets
import string
from collections import Counter
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidTag

st.set_page_config(
    page_title="KeyVault",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# Desain Ultra-Clean (Polos, tanpa kotak header, tanpa border tebal kiri)
st.markdown("""
<style>
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}
    .block-container {
        padding-top: 2.5rem;
        padding-bottom: 3rem;
        max-width: 1100px;
    }
    .clean-title {
        font-size: 2.75rem;
        font-weight: 800;
        color: #1D4ED8;
        margin: 0 0 0.2rem 0;
        letter-spacing: -0.03em;
        line-height: 1.1;
    }
    .clean-subtitle {
        font-size: 1.05rem;
        color: #64748B;
        margin: 0 0 1.75rem 0;
        font-weight: 400;
    }
    .pill-danger {
        background-color: #FEF2F2;
        border: 1px solid #FECACA;
        border-radius: 8px;
        padding: 0.9rem 1.15rem;
        margin: 0.75rem 0;
        color: #991B1B;
    }
    .pill-blue {
        background-color: #EFF6FF;
        border: 1px solid #BFDBFE;
        border-radius: 8px;
        padding: 0.9rem 1.15rem;
        margin: 0.75rem 0;
        color: #1E40AF;
    }
    .vault-item {
        background-color: #FFFFFF;
        border: 1px solid #E2E8F0;
        border-radius: 8px;
        padding: 1rem 1.25rem;
        margin-bottom: 0.65rem;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 2rem;
        border-bottom: 1px solid #E2E8F0;
        margin-bottom: 1rem;
    }
    .stTabs [data-baseweb="tab"] {
        padding: 0.6rem 0;
        font-weight: 500;
        color: #64748B;
    }
    .stTabs [aria-selected="true"] {
        color: #1D4ED8 !important;
        font-weight: 600;
    }
    .stButton > button[kind="primary"] {
        background-color: #1D4ED8;
        border-color: #1D4ED8;
    }
    .stButton > button[kind="primary"]:hover {
        background-color: #1E40AF;
        border-color: #1E40AF;
    }
</style>
""", unsafe_allow_html=True)

DB_FILE = "vault_database.json"

def load_db() -> dict:
    if os.path.exists(DB_FILE):
        with open(DB_FILE, "r") as f:
            return json.load(f)
    return {"users": {}}

def save_db(data: dict):
    with open(DB_FILE, "w") as f:
        json.dump(data, f, indent=2)

# ==========================================
# 1. KRIPTOGRAFI KLASIK (VIGENERE + KRIPTANALISIS)
# ==========================================
def vigenere_encrypt(text: str, key: str) -> str:
    res = []
    key = "".join([c.upper() for c in key if c.isalpha()])
    if not key:
        return text
    idx = 0
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shift = ord(key[idx % len(key)]) - ord('A')
            res.append(chr((ord(char) - base + shift) % 26 + base))
            idx += 1
        else:
            res.append(char)
    return "".join(res)

def vigenere_decrypt(cipher: str, key: str) -> str:
    res = []
    key = "".join([c.upper() for c in key if c.isalpha()])
    if not key:
        return cipher
    idx = 0
    for char in cipher:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shift = ord(key[idx % len(key)]) - ord('A')
            res.append(chr((ord(char) - base - shift) % 26 + base))
            idx += 1
        else:
            res.append(char)
    return "".join(res)

def crack_vigenere_length(cipher: str, max_len: int = 8) -> int:
    letters = [c.upper() for c in cipher if c.isalpha()]
    if len(letters) < 10:
        return 1
    scores = {}
    for k_len in range(1, min(max_len + 1, len(letters) // 2 + 1)):
        iocs = []
        for i in range(k_len):
            sub = letters[i::k_len]
            n = len(sub)
            if n > 1:
                freqs = Counter(sub)
                ioc = sum(f * (f - 1) for f in freqs.values()) / (n * (n - 1))
                iocs.append(ioc)
        if iocs:
            scores[k_len] = sum(iocs) / len(iocs)
    return max(scores, key=lambda k: -abs(scores[k] - 0.065)) if scores else 1

def crack_vigenere_key(cipher: str, key_len: int) -> str:
    target_freq = {'A': 0.15, 'E': 0.11, 'N': 0.09, 'I': 0.08, 'T': 0.07, 'O': 0.06, 'R': 0.06, 'S': 0.06, 'U': 0.05}
    letters = [c.upper() for c in cipher if c.isalpha()]
    guessed_key = ""
    for i in range(key_len):
        sub = letters[i::key_len]
        if not sub:
            guessed_key += "A"
            continue
        best_shift, best_score = 0, -1.0
        for shift in range(26):
            score = sum(target_freq.get(chr((ord(ch) - ord('A') - shift) % 26 + ord('A')), 0.01) for ch in sub)
            if score > best_score:
                best_score, best_shift = score, shift
        guessed_key += chr(ord('A') + best_shift)
    return guessed_key

# ==========================================
# 2. KRIPTOGRAFI MODERN (PBKDF2-SHA256 & AES-256-GCM)
# ==========================================
def derive_key(password: str, salt: bytes, iterations: int = 390000) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))

def hash_master_password(password: str) -> dict:
    salt = os.urandom(16)
    dk = derive_key(password, salt)
    return {
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": 390000,
        "salt_b64": base64.b64encode(salt).decode(),
        "verifier_b64": base64.b64encode(dk).decode()
    }

def verify_master_password(password: str, user_record: dict) -> bool:
    salt = base64.b64decode(user_record["salt_b64"])
    expected_dk = base64.b64decode(user_record["verifier_b64"])
    actual_dk = derive_key(password, salt, user_record["iterations"])
    return hmac.compare_digest(actual_dk, expected_dk)

def encrypt_vault_secret(secret_text: str, master_password: str) -> dict:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aes_key = derive_key(master_password, salt)
    aesgcm = AESGCM(aes_key)
    ct = aesgcm.encrypt(nonce, secret_text.encode("utf-8"), None)
    return {
        "salt_b64": base64.b64encode(salt).decode(),
        "nonce_b64": base64.b64encode(nonce).decode(),
        "ciphertext_b64": base64.b64encode(ct).decode()
    }

def decrypt_vault_secret(enc_obj: dict, master_password: str) -> str:
    salt = base64.b64decode(enc_obj["salt_b64"])
    nonce = base64.b64decode(enc_obj["nonce_b64"])
    ct = base64.b64decode(enc_obj["ciphertext_b64"])
    aes_key = derive_key(master_password, salt)
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ct, None).decode("utf-8")

def generate_strong_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))

# ==========================================
# HEADER POLOS & CLEAN
# ==========================================
st.markdown('<h1 class="clean-title">KeyVault</h1>', unsafe_allow_html=True)
st.markdown('<p class="clean-subtitle">Penyimpanan kata sandi terenkripsi dengan verifikasi autentikasi ulang</p>', unsafe_allow_html=True)

tab1, tab2, tab3, tab4 = st.tabs([
    "Cipher Klasik",
    "Studi Kasus Kebocoran",
    "Brankas Sandi",
    "Pengujian Sistem"
])

# ------------------------------------------
# TAB 1: BAGIAN KLASIK
# ------------------------------------------
with tab1:
    st.markdown("#### Simulasi Vigenère Cipher & Kriptanalisis")
    st.caption("Membuktikan kerentanan penyandian polialfabetik klasik terhadap analisis frekuensi huruf.")

    col1, col2 = st.columns(2, gap="large")
    with col1:
        sample_msg = (
            "KATA SANDI AKUN ADMINISTRATOR SISTEM KEUANGAN PERUSAHAAN "
            "ADALAH RAHASIA INTERNAL DAN TIDAK BOLEH DIBAGIKAN KEPADA PIHAK LUAR "
            "KEAMANAN AKSES PENGGUNA HARUS DILINDUNGI ALGORITMA KRIPTOGRAFI MODERN"
        )
        pt_in = st.text_area("Plaintext", value=sample_msg, height=120)
        v_key = st.text_input("Kunci Vigenère (Alfabet A-Z)", value="KUNCI")
        if st.button("Enkripsi", type="primary"):
            clean_key = "".join([c.upper() for c in v_key if c.isalpha()])
            if not pt_in.strip():
                st.markdown('<div class="pill-danger">Plaintext tidak boleh kosong.</div>', unsafe_allow_html=True)
            elif not clean_key:
                st.markdown('<div class="pill-danger">Kunci Vigenère wajib berisi minimal 1 huruf alfabet (A-Z).</div>', unsafe_allow_html=True)
            else:
                st.session_state["v_ct"] = vigenere_encrypt(pt_in, clean_key)
                st.markdown(f'<div class="pill-blue">Teks berhasil dienkripsi dengan kunci <b>{clean_key}</b> ({len(clean_key)} karakter).</div>', unsafe_allow_html=True)

    with col2:
        ct_in = st.text_area(
            "Ciphertext",
            value=st.session_state.get("v_ct", vigenere_encrypt(sample_msg, "KUNCI")),
            height=120
        )
        if st.button("Retas Tanpa Kunci"):
            clean_ct = ct_in or ""
            if len([c for c in clean_ct if c.isalpha()]) < 10:
                st.markdown('<div class="pill-danger">Ciphertext terlalu pendek untuk dianalisis frekuensinya (minimal 10 huruf).</div>', unsafe_allow_html=True)
            else:
                est_len = crack_vigenere_length(clean_ct)
                guessed = crack_vigenere_key(clean_ct, est_len)
                cracked = vigenere_decrypt(clean_ct, guessed)
                st.markdown(f"""
                <div class="pill-danger">
                    <strong>Kriptanalisis Berhasil</strong> — Panjang kunci terdeteksi <b>{est_len} karakter</b> 
                    dengan kunci <code>{guessed}</code>.
                </div>
                """, unsafe_allow_html=True)
                st.text_area("Hasil Dekripsi", value=cracked, height=95)

# ------------------------------------------
# TAB 2: DEMO KELEMAHAN LINKEDIN (SHA-1) & ADOBE (ECB)
# ------------------------------------------
with tab2:
    st.markdown("#### Komparasi Arsitektur: Insiden LinkedIn (2012) & Adobe (2013)")
    st.caption("Ketik kata sandi di bawah ini lalu tekan Enter atau klik tombol Uji untuk membandingkan keluaran rentan (merah) dan aman (biru).")

    c_lin, c_ado = st.columns(2, gap="large")
    with c_lin:
        st.markdown("##### LinkedIn 2012 — Unsalted SHA-1")
        st.write(
            "Tanpa penambahan *salt* acak per akun, dua pengguna yang memakai kata sandi sama "
            "menghasilkan nilai *hash* identik sehingga langsung terbuka lewat *rainbow table*."
        )
        pw_demo = st.text_input("Kata Sandi Uji", value="123456", key="lin_pw")
        st.button("Hitung Ulang Hash", key="btn_lin")

        sha1_u1 = hashlib.sha1(pw_demo.encode()).hexdigest()
        sha1_u2 = hashlib.sha1(pw_demo.encode()).hexdigest()

        st.markdown(f"""
        <div class="pill-danger">
            <strong>Rentan: SHA-1 Tanpa Salt</strong><br/>
            <span style="font-size:0.82rem; font-family:monospace;">
            User A: {sha1_u1}<br/>
            User B: {sha1_u2}<br/>
            Status: Hash 100% kembar untuk kata sandi "<code>{pw_demo}</code>".
            </span>
        </div>
        """, unsafe_allow_html=True)

        s1, s2 = os.urandom(16), os.urandom(16)
        h1 = base64.b64encode(derive_key(pw_demo, s1, 10000)).decode()[:36]
        h2 = base64.b64encode(derive_key(pw_demo, s2, 10000)).decode()[:36]

        st.markdown(f"""
        <div class="pill-blue">
            <strong>Aman: PBKDF2-HMAC-SHA256 + Random Salt</strong><br/>
            <span style="font-size:0.82rem; font-family:monospace;">
            User A (Salt A): {h1}...<br/>
            User B (Salt B): {h2}...<br/>
            Status: Hash berbeda total berkat salt acak 16-byte.
            </span>
        </div>
        """, unsafe_allow_html=True)

    with c_ado:
        st.markdown("##### Adobe 2013 — Mode Operasi ECB")
        st.write(
            "Mode ECB menyandikan tiap blok 16-byte secara deterministik tanpa *nonce*. "
            "Awalan kata sandi yang sama menghasilkan blok *ciphertext* kembar."
        )
        prefix_ecb = st.text_input("Awalan Kata Sandi Sama (16 karakter)", value="rahasia123456789", key="ecb_pref")
        st.button("Uji Enkripsi Blok ECB", key="btn_ecb")

        base_16 = prefix_ecb.encode("utf-8").ljust(16, b"X")[:16]
        p1 = base_16 + b"0000000000000001"
        p2 = base_16 + b"9999999999999999"

        dummy_ecb_key = b"0123456789ABCDEF"
        cipher_ecb = Cipher(algorithms.AES(dummy_ecb_key), modes.ECB())
        enc1 = cipher_ecb.encryptor()
        ct1 = enc1.update(p1) + enc1.finalize()
        enc2 = cipher_ecb.encryptor()
        ct2 = enc2.update(p2) + enc2.finalize()

        st.markdown(f"""
        <div class="pill-danger">
            <strong>Rentan: Enkripsi Mode ECB</strong><br/>
            <span style="font-size:0.82rem; font-family:monospace;">
            Akun 1 Blok-1: {ct1[:16].hex()}<br/>
            Akun 2 Blok-1: {ct2[:16].hex()}<br/>
            Status: Blok-1 identik, pola karakter awal bocor.
            </span>
        </div>
        """, unsafe_allow_html=True)

        aesgcm = AESGCM(os.urandom(32))
        gcm1 = aesgcm.encrypt(os.urandom(12), p1, None).hex()[:32]
        gcm2 = aesgcm.encrypt(os.urandom(12), p2, None).hex()[:32]

        st.markdown(f"""
        <div class="pill-blue">
            <strong>Aman: AES-256-GCM + Nonce Acak</strong><br/>
            <span style="font-size:0.82rem; font-family:monospace;">
            Akun 1 Cipher: {gcm1}...<br/>
            Akun 2 Cipher: {gcm2}...<br/>
            Status: Keluaran teracak penuh meski awalan sama.
            </span>
        </div>
        """, unsafe_allow_html=True)

# ------------------------------------------
# TAB 3: APLIKASI UTAMA (LOGIN & VAULT)
# ------------------------------------------
with tab3:
    db = load_db()
    active_user = st.session_state.get("logged_in_user")

    if not active_user or active_user not in db["users"]:
        st.markdown("#### Autentikasi Akun Utama")
        st.caption("Masuk untuk membuka brankas kata sandi, atau buat akun baru terlebih dahulu.")

        col_reg, col_log = st.columns(2, gap="large")
        with col_reg:
            st.markdown("**Registrasi Akun**")
            reg_user = st.text_input("Username", key="reg_u")
            reg_pass = st.text_input("Master Password (minimal 6 karakter)", type="password", key="reg_p")
            if st.button("Daftar"):
                if not reg_user or len(reg_pass) < 6:
                    st.markdown('<div class="pill-danger">Username wajib diisi dan Master Password minimal 6 karakter.</div>', unsafe_allow_html=True)
                elif reg_user in db["users"]:
                    st.markdown('<div class="pill-danger">Username sudah terdaftar.</div>', unsafe_allow_html=True)
                else:
                    db["users"][reg_user] = {
                        "auth": hash_master_password(reg_pass),
                        "vault": []
                    }
                    save_db(db)
                    st.markdown(f'<div class="pill-blue">Akun <b>{reg_user}</b> berhasil dibuat. Silakan masuk di panel sebelah kanan.</div>', unsafe_allow_html=True)

        with col_log:
            st.markdown("**Masuk ke Brankas**")
            log_user = st.text_input("Username", key="log_u")
            log_pass = st.text_input("Master Password", type="password", key="log_p")
            if st.button("Masuk", type="primary"):
                if log_user not in db["users"]:
                    st.markdown('<div class="pill-danger">Username tidak ditemukan.</div>', unsafe_allow_html=True)
                elif verify_master_password(log_pass, db["users"][log_user]["auth"]):
                    st.session_state["logged_in_user"] = log_user
                    st.rerun()
                else:
                    st.markdown('<div class="pill-danger">Autentikasi gagal. Master Password tidak sesuai.</div>', unsafe_allow_html=True)

    else:
        head_c1, head_c2 = st.columns([4.5, 1])
        with head_c1:
            st.markdown(f"#### Brankas Kredensial — `{active_user}`")
            st.caption("Kata sandi layanan dienkripsi dengan AES-256-GCM menggunakan salt dan nonce acak per entri.")
        with head_c2:
            if st.button("Keluar", use_container_width=True):
                st.session_state.pop("logged_in_user", None)
                st.rerun()

        st.divider()
        v_left, v_right = st.columns([1, 1.35], gap="large")

        with v_left:
            st.markdown("**Simpan Kata Sandi Baru**")
            srv_name = st.text_input("Nama Layanan", placeholder="Contoh: Gmail, Portal Akademik, BCA")
            srv_user = st.text_input("Email / Username", placeholder="nama@email.com")

            gen_col1, gen_col2 = st.columns([2.2, 1])
            with gen_col2:
                st.write("")
                st.write("")
                if st.button("Acak", use_container_width=True):
                    st.session_state["generated_srv_pw"] = generate_strong_password(16)
            with gen_col1:
                srv_pass = st.text_input(
                    "Kata Sandi Layanan",
                    value=st.session_state.get("generated_srv_pw", ""),
                    type="password"
                )

            confirm_mpw_save = st.text_input("Konfirmasi Master Password", type="password", key="mpw_save")

            if st.button("Simpan ke Brankas", type="primary"):
                if not verify_master_password(confirm_mpw_save, db["users"][active_user]["auth"]):
                    st.markdown('<div class="pill-danger">Konfirmasi Master Password salah.</div>', unsafe_allow_html=True)
                elif not srv_name or not srv_pass:
                    st.markdown('<div class="pill-danger">Lengkapi nama layanan dan kata sandi terlebih dahulu.</div>', unsafe_allow_html=True)
                else:
                    enc_item = encrypt_vault_secret(srv_pass, confirm_mpw_save)
                    db["users"][active_user]["vault"].append({
                        "service": srv_name,
                        "account": srv_user,
                        "encrypted": enc_item
                    })
                    save_db(db)
                    st.session_state.pop("generated_srv_pw", None)
                    st.rerun()

        with v_right:
            st.markdown("**Kredensial Tersimpan**")
            vault_list = db["users"][active_user]["vault"]

            if not vault_list:
                st.caption("Belum ada kata sandi tersimpan di brankas.")
            else:
                reauth_pw = st.text_input(
                    "Verifikasi Ulang Master Password untuk Membuka Sandi",
                    type="password",
                    placeholder="Ketik Master Password lalu tekan Enter...",
                    key="mpw_unlock"
                )

                for idx, item in enumerate(vault_list):
                    st.markdown(f"""
                    <div class="vault-item">
                        <strong style="color:#1D4ED8;">{item['service']}</strong> &mdash; <span style="color:#475569;">{item['account']}</span><br/>
                        <span style="font-size:0.8rem; color:#94A3B8; font-family:monospace;">
                            AES-256-GCM: {item['encrypted']['ciphertext_b64'][:44]}...
                        </span>
                    </div>
                    """, unsafe_allow_html=True)

                    act_c1, act_c2 = st.columns([3.5, 1])
                    with act_c1:
                        if reauth_pw:
                            try:
                                plain_pw = decrypt_vault_secret(item["encrypted"], reauth_pw)
                                st.code(plain_pw, language="text")
                            except InvalidTag:
                                st.markdown('<div class="pill-danger">Master Password salah atau data ciphertext telah dimodifikasi.</div>', unsafe_allow_html=True)
                        else:
                            st.caption("Status: Terkunci")
                    with act_c2:
                        if st.button("Hapus", key=f"del_{idx}", use_container_width=True):
                            db["users"][active_user]["vault"].pop(idx)
                            save_db(db)
                            st.rerun()

# ------------------------------------------
# TAB 4: PENGUJIAN OTOMATIS & BENCHMARK
# ------------------------------------------
with tab4:
    st.markdown("#### Validasi Algoritma, Integritas & Kinerja")
    st.caption("Pengujian menggunakan test vector resmi NIST & RFC 6070 serta simulasi manipulasi ciphertext.")

    if st.button("Jalankan Pengujian", type="primary"):
        results = []

        # 1. Official NIST Test Vector SHA-256
        nist_actual = hashlib.sha256(b"abc").hexdigest()
        nist_expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        results.append(("1. Test Vector Resmi NIST SHA-256 ('abc')", nist_actual == nist_expected, f"Digest terverifikasi: {nist_actual[:24]}..."))

        # 2. Official RFC 6070 Test Vector PBKDF2-HMAC-SHA256
        rfc_dk = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"salt", iterations=1).derive(b"password")
        rfc_expected = "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        results.append(("2. Test Vector Resmi RFC 6070 PBKDF2-HMAC-SHA256", rfc_dk.hex() == rfc_expected, "Keluaran penurunan kunci sesuai standar RFC"))

        # 3. Uji Unique Salt
        u1 = hash_master_password("RahasiaSama123")
        u2 = hash_master_password("RahasiaSama123")
        results.append(("3. Keunikan Salt Acak (Anti Rainbow Table)", u1["verifier_b64"] != u2["verifier_b64"], "Kata sandi identik menghasilkan verifier berbeda"))

        # 4. Uji Tampering Ciphertext AES-256-GCM
        enc_sample = encrypt_vault_secret("PasswordBCA999", "MasterPass123")
        raw_ct = bytearray(base64.b64decode(enc_sample["ciphertext_b64"]))
        raw_ct[0] ^= 0x01
        enc_sample["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode()
        tamper_caught = False
        try:
            decrypt_vault_secret(enc_sample, "MasterPass123")
        except InvalidTag:
            tamper_caught = True
        results.append(("4. Deteksi Modifikasi 1 Bit (AES-256-GCM Integrity)", tamper_caught, "Perubahan pada ciphertext langsung ditolak (InvalidTag)"))

        # 5. Uji Password Salah
        wrong_pw_rejected = not verify_master_password("PasswordSalah", u1)
        results.append(("5. Penolakan Autentikasi Kata Sandi Salah", wrong_pw_rejected, "Akses ditolak jika kredensial tidak cocok"))

        # 6. Benchmark Kinerja
        t0 = time.perf_counter()
        _ = derive_key("BenchmarkPass123", os.urandom(16), 390000)
        t_kdf = (time.perf_counter() - t0) * 1000

        t1 = time.perf_counter()
        aes_bench = AESGCM(os.urandom(32))
        for _ in range(1000):
            _ = aes_bench.encrypt(os.urandom(12), b"PasswordAkun123", None)
        t_aes = ((time.perf_counter() - t1) / 1000) * 1000

        results.append(("6. Pengukuran Kinerja (KDF 390k Iterasi & AES-256-GCM)", True, f"PBKDF2: {t_kdf:.1f} ms | AES-256-GCM: {t_aes:.4f} ms"))

        for title, passed, desc in results:
            if passed:
                st.markdown(f'<div class="pill-blue"><strong>{title} — LULUS</strong><br/><span style="font-size:0.88rem;">{desc}</span></div>', unsafe_allow_html=True)
            else:
                st.markdown(f'<div class="pill-danger"><strong>{title} — GAGAL</strong><br/><span style="font-size:0.88rem;">{desc}</span></div>', unsafe_allow_html=True)