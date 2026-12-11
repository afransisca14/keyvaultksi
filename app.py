import base64
import os
import platform
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from classical.vigenere_cipher import crack_vigenere, estimate_key_length, vigenere_encrypt
from modern.password_vault import SecurePasswordVault, VaultSecurityError


class CryptoVaultApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Secure Password Vault — Proyek Kriptografi (Kelompok 10)")
        self.geometry("780x580")
        self.resizable(False, False)
        self.mono_font = ("Menlo", 10) if platform.system() == "Darwin" else ("Consolas", 10)

        try:
            self.vault = SecurePasswordVault(db_path="demo_vault_users.json")
            self.key_source = "Variabel Lingkungan (.env)"
        except VaultSecurityError:
            self.vault = SecurePasswordVault(
                db_path="demo_vault_users.json",
                pepper_key=os.urandom(32),
                aes_key=os.urandom(32),
            )
            self.key_source = "Kunci Sesi Acak di Memori (os.urandom)"

        self._build_ui()

    def _build_ui(self) -> None:
        header = tk.Label(
            self,
            text="Aplikasi Penyimpanan Kata Sandi Aman (Argon2id + AES-256-GCM)",
            font=("Helvetica", 13, "bold"),
            pady=8,
        )
        header.pack()

        sub = tk.Label(
            self,
            text=f"Sumber Kunci: {self.key_source} | Penyimpanan Uji: demo_vault_users.json",
            font=("Helvetica", 9),
            fg="#444444",
        )
        sub.pack()

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=12, pady=10)

        tab_modern = ttk.Frame(notebook)
        tab_classic = ttk.Frame(notebook)
        tab_tamper = ttk.Frame(notebook)

        notebook.add(tab_modern, text="1. Registrasi & Verifikasi Login")
        notebook.add(tab_classic, text="2. Cipher Klasik & Kriptanalisis")
        notebook.add(tab_tamper, text="3. Uji Tamper Detection")

        self._build_modern_tab(tab_modern)
        self._build_classic_tab(tab_classic)
        self._build_tamper_tab(tab_tamper)

    def _build_modern_tab(self, parent: ttk.Frame) -> None:
        form = ttk.Frame(parent, padding=12)
        form.pack(fill="x")

        ttk.Label(form, text="Username (Dummy):").grid(row=0, column=0, sticky="w", pady=4)
        self.ent_user = ttk.Entry(form, width=32)
        self.ent_user.grid(row=0, column=1, padx=8, pady=4)

        ttk.Label(form, text="Password (min. 8 karakter):").grid(row=1, column=0, sticky="w", pady=4)
        self.ent_pass = ttk.Entry(form, width=32, show="*")
        self.ent_pass.grid(row=1, column=1, padx=8, pady=4)

        btns = ttk.Frame(form)
        btns.grid(row=2, column=0, columnspan=2, pady=8, sticky="w")
        ttk.Button(btns, text="Daftarkan Akun", command=self._handle_register).pack(side="left", padx=4)
        ttk.Button(btns, text="Verifikasi Login", command=self._handle_login).pack(side="left", padx=4)

        self.txt_modern_log = scrolledtext.ScrolledText(parent, height=17, font=self.mono_font)
        self.txt_modern_log.pack(fill="both", expand=True, padx=12, pady=8)

    def _build_classic_tab(self, parent: ttk.Frame) -> None:
        form = ttk.Frame(parent, padding=12)
        form.pack(fill="x")

        ttk.Label(form, text="Plaintext:").grid(row=0, column=0, sticky="w", pady=4)
        self.ent_v_plain = ttk.Entry(form, width=56)
        self.ent_v_plain.insert(
            0,
            "SISTEM KEAMANAN KREDENSIAL HARUS MENGGUNAKAN FUNGSI HASH KUAT DAN VERIFIKASI AMAN",
        )
        self.ent_v_plain.grid(row=0, column=1, padx=8, pady=4)

        ttk.Label(form, text="Kunci Vigenere:").grid(row=1, column=0, sticky="w", pady=4)
        self.ent_v_key = ttk.Entry(form, width=20)
        self.ent_v_key.insert(0, "KUNCI")
        self.ent_v_key.grid(row=1, column=1, sticky="w", padx=8, pady=4)

        ttk.Button(
            form, text="Enkripsi & Jalankan Kriptanalisis", command=self._handle_vigenere
        ).grid(row=2, column=1, sticky="w", padx=8, pady=6)

        self.txt_classic_log = scrolledtext.ScrolledText(parent, height=16, font=self.mono_font)
        self.txt_classic_log.pack(fill="both", expand=True, padx=12, pady=8)

    def _build_tamper_tab(self, parent: ttk.Frame) -> None:
        info = ttk.Frame(parent, padding=12)
        info.pack(fill="x")

        ttk.Label(
            info,
            text="Simulasi perubahan 1 byte ciphertext pada data tersimpan tanpa kunci rahasia:",
        ).pack(anchor="w")

        ttk.Label(info, text="Username Target:").pack(anchor="w", pady=(8, 2))
        self.ent_tamper_user = ttk.Entry(info, width=32)
        self.ent_tamper_user.pack(anchor="w")

        ttk.Button(
            info,
            text="Ubah 1 Byte Ciphertext & Uji Verifikasi",
            command=self._handle_tamper_demo,
        ).pack(anchor="w", pady=8)

        self.txt_tamper_log = scrolledtext.ScrolledText(parent, height=16, font=self.mono_font)
        self.txt_tamper_log.pack(fill="both", expand=True, padx=12, pady=8)

    def _handle_register(self) -> None:
        user = self.ent_user.get()
        pwd = self.ent_pass.get()
        try:
            rec = self.vault.register_user(user, pwd)
            self.txt_modern_log.insert(
                "end",
                f"[REGISTER SUKSES] User: {rec['username']}\n"
                f"  KDF / Cipher : {rec['kdf']} + {rec['cipher']}\n"
                f"  Nonce (B64)  : {rec['nonce_b64']}\n"
                f"  Cipher (B64) : {rec['ciphertext_b64'][:48]}...\n\n",
            )
            self.txt_modern_log.see("end")
        except Exception as exc:
            messagebox.showerror("Registrasi Gagal", str(exc))

    def _handle_login(self) -> None:
        user = self.ent_user.get()
        pwd = self.ent_pass.get()
        try:
            ok, msg = self.vault.verify_login(user, pwd)
            status = "BERHASIL" if ok else "DITOLAK"
            self.txt_modern_log.insert("end", f"[LOGIN {status}] {user}: {msg}\n\n")
            self.txt_modern_log.see("end")
        except VaultSecurityError as exc:
            self.txt_modern_log.insert("end", f"[PERINGATAN KEAMANAN] {exc}\n\n")
            self.txt_modern_log.see("end")

    def _handle_vigenere(self) -> None:
        pt = self.ent_v_plain.get()
        key = self.ent_v_key.get()
        try:
            ct = vigenere_encrypt(pt, key)
            top_ic = estimate_key_length(ct, max_len=10)[:3]
            best_len = top_ic[0][0] if top_ic else len(key)
            guessed_key, recovered = crack_vigenere(ct, best_len)
            self.txt_classic_log.delete("1.0", "end")
            self.txt_classic_log.insert(
                "end",
                f"Ciphertext             : {ct}\n"
                f"Estimasi Panjang Kunci : {top_ic}\n"
                f"Kunci Hasil Analisis   : {guessed_key}\n"
                f"Plaintext Terpulihkan  : {recovered}\n",
            )
        except Exception as exc:
            messagebox.showerror("Kesalahan Vigenere", str(exc))

    def _handle_tamper_demo(self) -> None:
        user = self.ent_tamper_user.get().strip().lower()
        db = self.vault._load_db()
        if user not in db["users"]:
            messagebox.showwarning("Tidak Ditemukan", "Daftarkan dulu username di Tab 1.")
            return

        raw_ct = bytearray(base64.b64decode(db["users"][user]["ciphertext_b64"]))
        raw_ct[0] ^= 0xFF
        tampered_record = dict(db["users"][user])
        tampered_record["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")

        self.txt_tamper_log.delete("1.0", "end")
        try:
            self.vault.decrypt_record_hash(user, tampered_record)
        except VaultSecurityError as exc:
            self.txt_tamper_log.insert(
                "end",
                f"Target Akun : {user}\n"
                f"Aksi Uji    : Mengubah 1 byte pertama ciphertext secara tidak sah\n"
                f"Hasil Sistem: DITOLAK -> {exc}\n",
            )


if __name__ == "__main__":
    app = CryptoVaultApp()
    app.mainloop()