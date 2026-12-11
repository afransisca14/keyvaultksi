import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv


class VaultSecurityError(Exception):
    """Kesalahan keamanan atau integritas data pada vault."""


class SecurePasswordVault:
    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        pepper_key: Optional[bytes] = None,
        aes_key: Optional[bytes] = None,
        time_cost: int = 3,
        memory_cost: int = 65536,
        parallelism: int = 2,
    ) -> None:
        load_dotenv()

        resolved_db = db_path or os.getenv("VAULT_DB_PATH", "vault_users.json")
        self.db_path = Path(resolved_db)

        if pepper_key is None:
            pepper_hex = os.getenv("VAULT_PEPPER_HEX", "").strip()
            if len(pepper_hex) != 64:
                raise VaultSecurityError(
                    "VAULT_PEPPER_HEX tidak ditemukan atau panjangnya bukan 32 byte (64 hex)."
                )
            pepper_key = bytes.fromhex(pepper_hex)

        if aes_key is None:
            aes_hex = os.getenv("VAULT_AES_KEY_HEX", "").strip()
            if len(aes_hex) != 64:
                raise VaultSecurityError(
                    "VAULT_AES_KEY_HEX tidak ditemukan atau panjangnya bukan 32 byte (64 hex)."
                )
            aes_key = bytes.fromhex(aes_hex)

        if len(pepper_key) < 16:
            raise VaultSecurityError("Panjang pepper minimal 16 byte.")
        if len(aes_key) not in (16, 24, 32):
            raise VaultSecurityError("Panjang kunci AES harus 16, 24, atau 32 byte.")

        self._pepper_key = pepper_key
        self._aes_key = aes_key
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )

    def _apply_pepper(self, password: str) -> bytes:
        return hmac.new(
            self._pepper_key, password.encode("utf-8"), hashlib.sha256
        ).digest()

    def hash_password(self, password: str) -> str:
        if len(password) < 8:
            raise ValueError("Kata sandi minimal 8 karakter.")
        peppered = self._apply_pepper(password)
        return self._hasher.hash(peppered)

    def verify_password_hash(self, stored_hash: str, password: str) -> bool:
        peppered = self._apply_pepper(password)
        try:
            return self._hasher.verify(stored_hash, peppered)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def encrypt_record_hash(self, username: str, argon2_hash: str) -> dict[str, str]:
        nonce = os.urandom(12)
        aad = f"user:{username.strip().lower()}".encode("utf-8")
        aesgcm = AESGCM(self._aes_key)
        ciphertext_with_tag = aesgcm.encrypt(nonce, argon2_hash.encode("utf-8"), aad)
        return {
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext_with_tag).decode("ascii"),
        }

    def decrypt_record_hash(self, username: str, record: dict[str, Any]) -> str:
        try:
            nonce = base64.b64decode(record["nonce_b64"])
            ciphertext_with_tag = base64.b64decode(record["ciphertext_b64"])
        except Exception as exc:
            raise VaultSecurityError("Format Base64 pada catatan penyimpanan rusak.") from exc

        aad = f"user:{username.strip().lower()}".encode("utf-8")
        aesgcm = AESGCM(self._aes_key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, aad)
            return plaintext.decode("utf-8")
        except InvalidTag as exc:
            raise VaultSecurityError(
                "Deteksi manipulasi data: tag autentikasi AES-GCM tidak valid."
            ) from exc

    def _load_db(self) -> dict[str, Any]:
        if not self.db_path.exists():
            return {"users": {}}
        with self.db_path.open("r", encoding="utf-8") as f:
            return json.load(f)

    def _save_db(self, data: dict[str, Any]) -> None:
        with self.db_path.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def register_user(self, username: str, password: str) -> dict[str, Any]:
        clean_user = username.strip().lower()
        if not clean_user:
            raise ValueError("Nama pengguna tidak boleh kosong.")

        db = self._load_db()
        if clean_user in db["users"]:
            raise ValueError(f"Pengguna '{clean_user}' sudah terdaftar.")

        argon2_hash = self.hash_password(password)
        encrypted_payload = self.encrypt_record_hash(clean_user, argon2_hash)

        record = {
            "username": clean_user,
            "kdf": "Argon2id",
            "cipher": "AES-256-GCM",
            "nonce_b64": encrypted_payload["nonce_b64"],
            "ciphertext_b64": encrypted_payload["ciphertext_b64"],
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        db["users"][clean_user] = record
        self._save_db(db)
        return record

    def verify_login(self, username: str, password: str) -> tuple[bool, str]:
        clean_user = username.strip().lower()
        db = self._load_db()
        record = db["users"].get(clean_user)
        if record is None:
            return False, "Akun tidak ditemukan."

        stored_hash = self.decrypt_record_hash(clean_user, record)
        if self.verify_password_hash(stored_hash, password):
            return True, "Verifikasi login berhasil (Argon2id dan AES-256-GCM valid)."
        return False, "Kata sandi salah."