from collections import Counter

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
FREQ_ID = {
    "A": 0.145, "E": 0.085, "I": 0.085, "N": 0.085, "T": 0.055,
    "R": 0.052, "U": 0.050, "K": 0.048, "S": 0.047, "D": 0.045,
    "L": 0.038, "M": 0.037, "G": 0.035, "B": 0.025, "P": 0.025,
    "Y": 0.020, "H": 0.020, "J": 0.015, "C": 0.012, "W": 0.008,
    "O": 0.008, "F": 0.003, "V": 0.002, "Z": 0.001, "X": 0.001, "Q": 0.001,
}


def _clean_text(text: str) -> str:
    return "".join(ch for ch in text.upper() if ch in ALPHABET)


def vigenere_encrypt(plaintext: str, key: str) -> str:
    clean_pt = _clean_text(plaintext)
    clean_key = _clean_text(key)
    if not clean_key:
        raise ValueError("Kunci Vigenere harus mengandung minimal satu huruf A-Z.")
    return "".join(
        ALPHABET[(ALPHABET.index(ch) + ALPHABET.index(clean_key[i % len(clean_key)])) % 26]
        for i, ch in enumerate(clean_pt)
    )


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    clean_ct = _clean_text(ciphertext)
    clean_key = _clean_text(key)
    if not clean_key:
        raise ValueError("Kunci Vigenere harus mengandung minimal satu huruf A-Z.")
    return "".join(
        ALPHABET[(ALPHABET.index(ch) - ALPHABET.index(clean_key[i % len(clean_key)])) % 26]
        for i, ch in enumerate(clean_ct)
    )


def index_of_coincidence(text: str) -> float:
    clean = _clean_text(text)
    n = len(clean)
    if n < 2:
        return 0.0
    counts = Counter(clean)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def estimate_key_length(ciphertext: str, max_len: int = 12) -> list[tuple[int, float]]:
    clean = _clean_text(ciphertext)
    scores: list[tuple[int, float]] = []
    for k in range(1, min(max_len, len(clean) // 2) + 1):
        cosets = ["".join(clean[i] for i in range(idx, len(clean), k)) for idx in range(k)]
        avg_ic = sum(index_of_coincidence(c) for c in cosets) / k
        scores.append((k, round(avg_ic, 4)))
    return sorted(scores, key=lambda x: x[1], reverse=True)

def select_key_length(scores: list[tuple[int, float]], tolerance: float = 0.85) -> int:
    best = max(score for _, score in scores)
    return min(k for k, score in scores if score >= tolerance * best)


def crack_vigenere(ciphertext: str, key_len: int) -> tuple[str, str]:
    clean = _clean_text(ciphertext)
    recovered_key: list[str] = []

    for idx in range(key_len):
        slice_str = "".join(clean[i] for i in range(idx, len(clean), key_len))
        best_shift = 0
        best_chi2 = float("inf")

        for shift in range(26):
            shifted = "".join(ALPHABET[(ALPHABET.index(ch) - shift) % 26] for ch in slice_str)
            n = len(shifted)
            counts = Counter(shifted)
            chi2 = 0.0
            for letter, exp_freq in FREQ_ID.items():
                expected = exp_freq * n
                observed = counts.get(letter, 0)
                if expected > 0:
                    chi2 += ((observed - expected) ** 2) / expected
            if chi2 < best_chi2:
                best_chi2 = chi2
                best_shift = shift

        recovered_key.append(ALPHABET[best_shift])

    key_guess = "".join(recovered_key)
    plaintext_guess = vigenere_decrypt(clean, key_guess)
    return key_guess, plaintext_guess


if __name__ == "__main__":
    sample_plain = (
        "SISTEM KEAMANAN KREDENSIAL HARUS MENGGUNAKAN FUNGSI HASH KUAT DAN "
        "VERIFIKASI YANG AMAN AGAR AKUN PENGGUNA TIDAK MUDAH DIBOBOL"
    )
    secret_key = "KUNCI"
    cipher = vigenere_encrypt(sample_plain, secret_key)
    top_candidates = estimate_key_length(cipher, max_len=10)[:3]
    best_len = select_key_length(estimate_key_length(cipher, max_len=10)) if top_candidates else len(secret_key)
    guessed_key, guessed_plain = crack_vigenere(cipher, key_len=best_len)

    print("Ciphertext             :", cipher)
    print("Kandidat Panjang Kunci :", top_candidates)
    print("Tebakan Kunci           :", guessed_key)
    print("Dekripsi Kriptanalisis :", guessed_plain)