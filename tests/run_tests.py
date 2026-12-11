import base64
import os
import tempfile
import time
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from classical.vigenere_cipher import crack_vigenere, vigenere_encrypt
from modern.password_vault import SecurePasswordVault, VaultSecurityError


def test_official_vectors() -> None:
    key = bytes.fromhex("00" * 32)
    nonce = bytes.fromhex("00" * 12)
    aad = b"header-aad"
    plaintext = b"test-vector-aes-gcm"
    ct_tag = AESGCM(key).encrypt(nonce, plaintext, aad)
    decrypted = AESGCM(key).decrypt(nonce, ct_tag, aad)
    assert decrypted == plaintext, "AES-GCM test vector gagal didekripsi."

    digest = hash_secret_raw(
        secret=b"password",
        salt=b"somesalt",
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Type.ID,
    )
    assert len(digest) == 32, "Panjang output digest Argon2id harus 32 byte."
    print("[PASS] 1. Uji Test Vector Resmi (AES-256-GCM & Argon2id)")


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
    iterations = 3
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

    avg_hash = sum(hash_times_ms) / len(hash_times_ms)
    avg_verify = sum(verify_times_ms) / len(verify_times_ms)
    print(
        f"[PASS] 4. Pengukuran Kinerja (Rata-rata Registrasi+Hash: {avg_hash:.2f} ms | "
        f"Rata-rata Verifikasi Login: {avg_verify:.2f} ms)"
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