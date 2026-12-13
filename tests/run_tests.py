import base64
import hashlib
import hmac
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from classical.vigenere_cipher import crack_vigenere, vigenere_encrypt
from modern.password_vault import SecurePasswordVault, VaultSecurityError


def test_official_vectors() -> None:
    # (a) AES-256-GCM: Test Case 16 (McGrew & Viega), dipakai sebagai acuan NIST SP 800-38D.
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    nonce = bytes.fromhex("cafebabefacedbaddecaf888")
    plaintext = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    )
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    exp_ct = bytes.fromhex(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
    )
    exp_tag = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")
    out = AESGCM(key).encrypt(nonce, plaintext, aad)
    assert out == exp_ct + exp_tag, "AES-256-GCM tidak cocok dengan test vector resmi."

    # (b) HMAC-SHA-256: RFC 4231 Test Case 1.
    mac = hmac.new(bytes.fromhex("0b" * 20), b"Hi There", hashlib.sha256).hexdigest()
    assert mac == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", (
        "HMAC-SHA-256 tidak cocok dengan RFC 4231."
    )

    # (c) Argon2id: known-answer test dari implementasi referensi Argon2 (t=2, m=65536 KiB, p=1).
    digest = hash_secret_raw(
        secret=b"password",
        salt=b"somesalt",
        time_cost=2,
        memory_cost=65536,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
    )
    assert digest.hex() == "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7", (
        "Argon2id tidak cocok dengan known-answer test referensi."
    )
    print("[PASS] 1. Uji Test Vector Resmi (AES-256-GCM, HMAC-SHA-256, Argon2id)")


def test_tamper_detection(vault: SecurePasswordVault) -> None:
    user = "uji_tamper"
    vault.register_user(user, "RahasiaAman123!")
    db = vault._load_db()
    raw_ct = bytearray(base64.b64decode(db["users"][user]["ciphertext_b64"]))
    raw_ct[-1] ^= 0x01

    tampered_record = dict(db["users"][user])
    tampered_record["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")

    try:
        vault.decrypt_record_hash(user, tampered_record)
        raise AssertionError("Tamper detection gagal: manipulasi data seharusnya ditolak.")
    except VaultSecurityError:
        print("[PASS] 2. Uji Tamper Detection (Manipulasi data terdeteksi & ditolak)")


def test_wrong_password_and_wrong_key(vault: SecurePasswordVault) -> None:
    user = "uji_kredensial"
    vault.register_user(user, "KataSandiBenar#1")

    ok_wrong_pwd, _ = vault.verify_login(user, "KataSandiSalah#1")
    assert not ok_wrong_pwd, "Kata sandi salah seharusnya gagal login."

    wrong_key_vault = SecurePasswordVault(
        db_path=vault.db_path,
        pepper_key=os.urandom(32),
        aes_key=os.urandom(32),
    )
    db = vault._load_db()
    try:
        wrong_key_vault.decrypt_record_hash(user, db["users"][user])
        raise AssertionError("Kunci AES salah seharusnya gagal mendekripsi catatan.")
    except VaultSecurityError:
        print("[PASS] 3. Uji Kata Sandi Salah & Kunci Salah (Keduanya ditolak)")


def test_performance(vault: SecurePasswordVault) -> None:
    iterations = 5
    hash_times_ms: list[float] = []
    verify_times_ms: list[float] = []

    for i in range(iterations):
        uname = f"perf_user_{i}"
        pwd = f"PerfPass#{i}2026"
        t0 = time.perf_counter()
        vault.register_user(uname, pwd)
        hash_times_ms.append((time.perf_counter() - t0) * 1000)

        t1 = time.perf_counter()
        ok, _ = vault.verify_login(uname, pwd)
        verify_times_ms.append((time.perf_counter() - t1) * 1000)
        assert ok

    print(
        f"[PASS] 4. Pengukuran Kinerja ({iterations} iterasi) | "
        f"Registrasi: rata-rata {sum(hash_times_ms)/iterations:.2f} ms "
        f"(min {min(hash_times_ms):.2f}, maks {max(hash_times_ms):.2f}) | "
        f"Verifikasi login: rata-rata {sum(verify_times_ms)/iterations:.2f} ms "
        f"(min {min(verify_times_ms):.2f}, maks {max(verify_times_ms):.2f})"
    )


def test_classical_cipher_weakness() -> None:
    pt = (
        "KEAMANAN SISTEM INFORMASI MEMBUTUHKAN ALGORITMA KRIPTOGRAFI MODERN "
        "YANG TERUJI DAN TIDAK MENGANDALKAN CIPHER KLASIK"
    )
    ct = vigenere_encrypt(pt, "KUNCI")
    guessed_key, recovered = crack_vigenere(ct, key_len=5)
    assert guessed_key == "KUNCI" and recovered == "".join(c for c in pt.upper() if c.isalpha())
    print("[PASS] Tambahan: Vigenere cipher berhasil dipecahkan via analisis frekuensi")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp_dir:
        temp_db = Path(tmp_dir) / "test_vault.json"
        vault = SecurePasswordVault(
            db_path=temp_db,
            pepper_key=os.urandom(32),
            aes_key=os.urandom(32),
        )
        test_official_vectors()
        test_tamper_detection(vault)
        test_wrong_password_and_wrong_key(vault)
        test_performance(vault)
        test_classical_cipher_weakness()
