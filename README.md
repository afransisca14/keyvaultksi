KeyVault: Penyimpanan Kata Sandi Aman dan Verifikasi Login Berbasis Kriptografi Modern

Tugas Akhir Keamanan Sistem Informasi, Kelompok 10, Universitas Pradita. Aplikasi prototipe lokal (bukan untuk produksi) yang menggabungkan Argon2id, pepper HMAC-SHA-256, AES-256-GCM, dan verifikasi OTP enam digit, ditambah demonstrasi kriptanalisis Vigenère cipher.

Struktur Repositori
app.py                      Server HTTP (http.server) dan antarmuka web KeyVault
modern/password_vault.py    Kelas SecurePasswordVault (Argon2id + pepper + AES-256-GCM)
classical/vigenere_cipher.py  Vigenère cipher, Index of Coincidence, dan analisis frekuensi
tests/run_tests.py          Empat pengujian wajib + uji Vigenère
requirements.txt            Dependensi Python
.env.example                Contoh konfigurasi rahasia (salin menjadi .env)
Persyaratan
Python 3.11 atau lebih baru (dikembangkan dan diuji dengan Python 3.13)
Dependensi pada requirements.txt: argon2-cffi, cryptography, python-dotenv, qrcode
Instalasi
bash
python -m venv .venv
# Windows : .venv\Scripts\activate
# macOS/Linux : source .venv/bin/activate
pip install -r requirements.txt
Konfigurasi Kunci dan Rahasia

Kunci tidak ditulis di kode sumber. Buat berkas .env (sudah ada di .gitignore):

bash
python -c "import secrets; print('VAULT_PEPPER_KEY=' + secrets.token_hex(32)); print('VAULT_AES_KEY=' + secrets.token_hex(32))" > .env

Setiap nilai harus berupa 64 karakter heksadesimal (32 byte). Jika .env tidak ada atau tidak lengkap, aplikasi memakai kunci acak sementara di memori (os.urandom). Pada mode ini, setelah server dimulai ulang, akun yang sudah tersimpan tidak dapat didekripsi lagi. Footer aplikasi menampilkan "Sumber Kunci" yang sedang dipakai.

Menjalankan Aplikasi
bash
python app.py

Buka http://127.0.0.1:8765. Untuk alur OTP, pindai kode QR dengan ponsel yang terhubung ke jaringan Wi-Fi/LAN yang sama. Data uji disimpan pada demo_vault_users.json (data sintetis, tidak di-commit).

Alur: (1) Masuk atau Daftar, (2) masukkan 6 digit OTP dari ponsel (berlaku 300 detik), (3) verifikasi berhasil. Tab "Uji Keamanan dan Vigenère" berisi laboratorium Vigenère dan simulasi manipulasi data. Gunakan akun terpisah untuk uji manipulasi karena akun yang dimanipulasi tidak dapat login lagi.

Menjalankan Pengujian
bash
python tests/run_tests.py

Cakupan: (1) test vector resmi AES-256-GCM, HMAC-SHA-256 (RFC 4231), dan Argon2id; (2) deteksi manipulasi data; (3) kata sandi salah dan kunci salah; (4) pengukuran kinerja dalam milidetik; serta uji pemecahan Vigenère.

Parameter Kriptografi
Komponen	Konfigurasi
Argon2id	salt acak 16 byte per pengguna, time cost 3, memory 65.536 KiB (64 MiB), paralelisme 2, keluaran 32 byte
Pepper	HMAC-SHA-256 dengan kunci 32 byte dari variabel lingkungan
AES-GCM	kunci 256-bit, nonce acak 96-bit, tag 128-bit, AAD = user:<username>
OTP	6 digit dari secrets.randbelow, berlaku 300 detik, dibandingkan dengan hmac.compare_digest
Batasan Prototipe
Server berjalan dengan HTTP tanpa TLS dan mengikat ke 0.0.0.0 agar ponsel dapat memindai QR. Gunakan hanya di jaringan tepercaya.
Belum ada pembatasan laju percobaan gagal (rate limiting) pada login dan OTP.
OTP bersifat demonstrasi dua tahap lewat perangkat kedua, bukan TOTP (RFC 6238) yang terikat pada perangkat terdaftar.
Penyimpanan berupa berkas JSON tanpa penguncian berkas.
Etika

Seluruh pengembangan dan pengujian dilakukan lokal dengan data sintetis. Tidak ada data kredensial milik pihak lain.