"""
PQC Classifier — Borrowed from cbom-generator's pqc_classifier.c
5-category classification: SAFE / TRANSITIONAL / DEPRECATED / UNSAFE / UNKNOWN
Break year estimates based on NIST IR 8413 + NSA CNSA 2.0
Algorithm name normalization
"""

import re
from enum import Enum
from typing import Optional


class PqcCategory(Enum):
    SAFE = "Safe"
    TRANSITIONAL = "Transitional"
    DEPRECATED = "Deprecated"
    UNSAFE = "Unsafe"
    UNKNOWN = "Unknown"


# ─── Algorithm Name Normalization ────────────────────────────────────────────


def normalize_algorithm_name(name: str) -> str:
    """Normalize algorithm names from various sources to canonical form."""
    if not name:
        return "Unknown"

    n = name.strip()

    # Kernel crypto API → standard names
    KERNEL_MAP = {
        "gcm(aes)": "AES-256-GCM",
        "cbc(aes)": "AES-256-CBC",
        "hmac(sha256)": "HMAC-SHA256",
        "hmac(sha384)": "HMAC-SHA384",
        "hmac(sha512)": "HMAC-SHA512",
        "sha256": "SHA-256",
        "sha384": "SHA-384",
        "sha512": "SHA-512",
        "ecdh": "ECDH",
        "ecdsa": "ECDSA",
        "rsa": "RSA",
    }
    lower = n.lower()
    if lower in KERNEL_MAP:
        return KERNEL_MAP[lower]

    # Normalize separators
    n = re.sub(r"[_\s]+", "-", n)
    n = re.sub(r"--+", "-", n)

    # Common cipher suite → algorithm extraction
    # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 → AES-256-GCM
    if "WITH_" in n.upper() or "-WITH-" in n.lower():
        parts = re.split(r"[-_]WITH[-_]", n, flags=re.IGNORECASE)
        if len(parts) > 1:
            rest = parts[1]
            # Extract the cipher part
            cipher_match = re.match(
                r"(AES[-_]?\d+[-_]?(?:GCM|CCM|CBC|CTR)|CHACHA20[-_]?POLY1305|3DES|RC4|CAMELLIA[-_]?\d+)",
                rest,
                re.IGNORECASE,
            )
            if cipher_match:
                n = cipher_match.group(1)

    # Normalize AES variants
    n = re.sub(r"AES[-_]?128[-_]?GCM", "AES-128-GCM", n, flags=re.IGNORECASE)
    n = re.sub(r"AES[-_]?256[-_]?GCM", "AES-256-GCM", n, flags=re.IGNORECASE)
    n = re.sub(r"AES[-_]?128[-_]?CCM", "AES-128-CCM", n, flags=re.IGNORECASE)
    n = re.sub(r"AES[-_]?256[-_]?CCM", "AES-256-CCM", n, flags=re.IGNORECASE)
    n = re.sub(r"AES[-_]?128[-_]?CBC", "AES-128-CBC", n, flags=re.IGNORECASE)
    n = re.sub(r"AES[-_]?256[-_]?CBC", "AES-256-CBC", n, flags=re.IGNORECASE)
    n = re.sub(r"CHACHA20[-_]?POLY1305", "ChaCha20-Poly1305", n, flags=re.IGNORECASE)

    return n


# ─── PQC Classification ─────────────────────────────────────────────────────

# NIST-finalized PQC algorithms (FIPS 203/204/205)
# These are compared against hyphen-stripped lowercase names
NIST_PQC_ALGOS = {
    "mlkem",
    "mlkem768",
    "mlkem1024",
    "kyber",  # Key encapsulation
    "mldsa",
    "mldsa44",
    "mldsa65",
    "mldsa87",
    "dilithium",  # Digital signatures
    "slhdsa",
    "sphincs",  # Hash-based signatures
    "falcon",  # Lattice-based signatures
}

# Pre-standardization PQC (still quantum-safe)
PRE_STANDARD_PQC = {
    "sntrup",
    "sntrup761",  # NTRU Prime
    "ntruprime",
    "bikel",  # BIKE
    "hqc",  # HQC
    "mceliece",  # Classic McEliece
    "frodokem",  # FrodoKEM
}

HYBRID_INDICATORS = {
    "x25519",
    "p256",
    "p384",
    "p521",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "ecdh",
    "ecdsa",
}

DEPRECATED_ALGOS = {
    "md5",
    "sha-1",
    "sha1",
    "rc4",
    "des",
    "3des",
    "diffie-hellman-group1",
    "diffie-hellman-group14-sha1",
}


def _is_nist_finalized(name_lower: str) -> bool:
    return any(pqc in name_lower for pqc in NIST_PQC_ALGOS)


def _is_pre_standard_pqc(name_lower: str) -> bool:
    return any(pqc in name_lower for pqc in PRE_STANDARD_PQC)


def _is_hybrid(name_lower: str) -> bool:
    has_pqc = _is_nist_finalized(name_lower) or _is_pre_standard_pqc(name_lower)
    has_classical = any(c in name_lower for c in HYBRID_INDICATORS)
    return has_pqc and has_classical


def _is_deprecated(name_lower: str) -> bool:
    return any(d in name_lower for d in DEPRECATED_ALGOS)


def _extract_key_size(name_lower: str) -> Optional[int]:
    """Extract key size from algorithm name like rsa-2048, aes-256, etc."""
    # Ignore standalone hash sizes if they are part of "sha256", "sha384", etc.
    clean_name = re.sub(r"sha(256|384|512)", "sha", name_lower)
    m = re.search(r"(\d{3,5})", clean_name)
    if m:
        return int(m.group(1))
    # Fallback to original if no match in clean_name, but be careful
    m = re.search(r"(\d{3,5})", name_lower)
    if m:
        val = int(m.group(1))
        # If it's a common hash size and "sha" is present, ignore it if it's the only number
        if val in (256, 384, 512) and "sha" in name_lower:
            # Check if there's ANOTHER number
            other_numbers = re.findall(r"(\d{3,5})", name_lower)
            if len(other_numbers) == 1:
                return None
        return val
    return None


def classify_algorithm(
    algorithm_name: str, key_size: int = 0, primitive: str = ""
) -> dict:
    """
    Classify an algorithm for PQC safety.
    Returns dict with: category, break_year, hybrid, pqc_details
    """
    if not algorithm_name or algorithm_name == "Unknown":
        return {
            "category": PqcCategory.UNKNOWN.value,
            "break_year": None,
            "hybrid": False,
            "quantum_vulnerable": None,
        }

    name_lower = algorithm_name.lower().replace("-", "").replace("_", "")
    ks = key_size or _extract_key_size(name_lower.replace("-", "-")) or 0

    # 1. NIST-finalized PQC → SAFE
    if _is_nist_finalized(name_lower):
        is_hybrid = _is_hybrid(name_lower)
        return {
            "category": PqcCategory.SAFE.value,
            "break_year": None,
            "hybrid": is_hybrid,
            "quantum_vulnerable": False,
        }

    # 2. Pre-standard PQC (sntrup, etc.) → SAFE
    if _is_pre_standard_pqc(name_lower):
        is_hybrid = _is_hybrid(name_lower)
        return {
            "category": PqcCategory.SAFE.value,
            "break_year": None,
            "hybrid": is_hybrid,
            "quantum_vulnerable": False,
        }

    # 3. Hybrid (classical + PQC) → SAFE
    if _is_hybrid(name_lower):
        return {
            "category": PqcCategory.SAFE.value,
            "break_year": None,
            "hybrid": True,
            "quantum_vulnerable": False,
        }

    # 4. Symmetric ciphers with ≥256-bit key → SAFE
    if any(c in name_lower for c in ["aes256", "aes-256", "chacha20"]):
        return {
            "category": PqcCategory.SAFE.value,
            "break_year": None,
            "hybrid": False,
            "quantum_vulnerable": False,
        }

    # 5. Deprecated algorithms → DEPRECATED
    if _is_deprecated(name_lower):
        return {
            "category": PqcCategory.DEPRECATED.value,
            "break_year": 2025,
            "hybrid": False,
            "quantum_vulnerable": True,
        }

    # 6. RSA classification — exclude cipher suite names that contain AES sizes
    if "rsa" in name_lower and "aes" not in name_lower:
        if ks > 0 and ks < 2048:
            return {
                "category": PqcCategory.UNSAFE.value,
                "break_year": 2030,
                "hybrid": False,
                "quantum_vulnerable": True,
            }
        elif ks >= 4096:
            return {
                "category": PqcCategory.TRANSITIONAL.value,
                "break_year": 2045,
                "hybrid": False,
                "quantum_vulnerable": True,
            }
        elif ks >= 3072:
            return {
                "category": PqcCategory.TRANSITIONAL.value,
                "break_year": 2040,
                "hybrid": False,
                "quantum_vulnerable": True,
            }
        else:  # 2048 or unknown
            return {
                "category": PqcCategory.TRANSITIONAL.value,
                "break_year": 2035,
                "hybrid": False,
                "quantum_vulnerable": True,
            }

    # 7. ECDSA / ECDH classification
    if any(e in name_lower for e in ["ecdsa", "ecdh", "ecdsasign"]):
        if ks >= 521 or "p521" in name_lower or "521" in name_lower:
            return {
                "category": PqcCategory.TRANSITIONAL.value,
                "break_year": 2045,
                "hybrid": False,
                "quantum_vulnerable": True,
            }
        elif ks >= 384 or "p384" in name_lower or "384" in name_lower:
            return {
                "category": PqcCategory.TRANSITIONAL.value,
                "break_year": 2040,
                "hybrid": False,
                "quantum_vulnerable": True,
            }
        else:  # P-256 or unknown
            return {
                "category": PqcCategory.TRANSITIONAL.value,
                "break_year": 2035,
                "hybrid": False,
                "quantum_vulnerable": True,
            }

    # 8. DSA (non-EC) → UNSAFE
    if ("dsa" in name_lower or "dss" in name_lower) and "ecdsa" not in name_lower:
        return {
            "category": PqcCategory.UNSAFE.value,
            "break_year": 2030,
            "hybrid": False,
            "quantum_vulnerable": True,
        }

    # 9. Ed25519/Ed448/X25519 → TRANSITIONAL
    if any(e in name_lower for e in ["ed25519", "ed448", "x25519", "curve25519"]):
        return {
            "category": PqcCategory.TRANSITIONAL.value,
            "break_year": 2035,
            "hybrid": False,
            "quantum_vulnerable": True,
        }

    # 10. AES-128/192 → TRANSITIONAL
    if any(a in name_lower for a in ["aes128", "aes-128", "aes192", "aes-192"]):
        return {
            "category": PqcCategory.TRANSITIONAL.value,
            "break_year": 2035,
            "hybrid": False,
            "quantum_vulnerable": True,
        }

    # 11. DH/DHE — check BEFORE SHA hash (DH names contain "sha256" etc.)
    if (
        "diffiehellman" in name_lower
        or name_lower.startswith("dh")
        or "dhe" in name_lower
    ):
        if ks > 0 and ks < 2048:
            return {
                "category": PqcCategory.UNSAFE.value,
                "break_year": 2030,
                "hybrid": False,
                "quantum_vulnerable": True,
            }
        else:
            return {
                "category": PqcCategory.TRANSITIONAL.value,
                "break_year": 2035,
                "hybrid": False,
                "quantum_vulnerable": True,
            }

    # 12. SHA-2/SHA-3/BLAKE → TRANSITIONAL (hash functions are quantum-resistant at sufficient output)
    if any(
        h in name_lower
        for h in [
            "sha256",
            "sha-256",
            "sha384",
            "sha-384",
            "sha512",
            "sha-512",
            "sha3",
            "blake",
        ]
    ):
        return {
            "category": PqcCategory.SAFE.value,
            "break_year": None,
            "hybrid": False,
            "quantum_vulnerable": False,
        }

    # 13. Camellia, ARIA, SEED, etc. → TRANSITIONAL
    if any(
        s in name_lower
        for s in ["camellia", "aria", "seed", "idea", "blowfish", "twofish"]
    ):
        return {
            "category": PqcCategory.TRANSITIONAL.value,
            "break_year": 2035,
            "hybrid": False,
            "quantum_vulnerable": True,
        }

    # Default: UNKNOWN
    return {
        "category": PqcCategory.UNKNOWN.value,
        "break_year": None,
        "hybrid": False,
        "quantum_vulnerable": None,
    }


def classify_cipher_suite(cipher_name: str) -> dict:
    """
    Classify a full TLS cipher suite name.
    Extracts the key exchange, authentication, cipher, and MAC components,
    then classifies each.
    """
    normalized = normalize_algorithm_name(cipher_name)
    overall = classify_algorithm(normalized)

    # Also classify the key exchange component
    kex_classify = {"category": PqcCategory.UNKNOWN.value, "break_year": None}
    if any(
        p in cipher_name.lower()
        for p in ["x25519mlkem", "p256mlkem", "mlkem", "sntrup"]
    ):
        kex_classify = classify_algorithm("X25519MLKEM768")
    elif "ecdhe" in cipher_name.lower():
        kex_classify = classify_algorithm("ECDHE-P256")
    elif "dhe" in cipher_name.lower():
        kex_classify = classify_algorithm("DHE-2048")

    return {
        "algorithm": normalized,
        "cipher_suite": cipher_name,
        "category": overall["category"],
        "break_year": overall.get("break_year"),
        "hybrid": overall.get("hybrid", False),
        "quantum_vulnerable": overall.get("quantum_vulnerable"),
        "kex_category": kex_classify["category"],
    }


def compute_readiness_score(classifications: list) -> float:
    """
    Compute PQC readiness score (0-100) from a list of classification results.
    SAFE=100, TRANSITIONAL=60, DEPRECATED=20, UNSAFE=0, UNKNOWN=50
    """
    if not classifications:
        return 0.0

    weights = {
        PqcCategory.SAFE.value: 100,
        PqcCategory.TRANSITIONAL.value: 60,
        PqcCategory.DEPRECATED.value: 20,
        PqcCategory.UNSAFE.value: 0,
        PqcCategory.UNKNOWN.value: 50,
    }

    total = sum(weights.get(c.get("category", "Unknown"), 50) for c in classifications)
    return round(total / len(classifications), 1)


def get_break_year_summary(classifications: list) -> dict:
    """Count assets by break year."""
    summary = {"2030": 0, "2035": 0, "2040": 0, "2045": 0, "safe": 0, "unknown": 0}
    for c in classifications:
        by = c.get("break_year")
        if by is None:
            if c.get("category") == PqcCategory.SAFE.value:
                summary["safe"] += 1
            else:
                summary["unknown"] += 1
        elif by <= 2030:
            summary["2030"] += 1
        elif by <= 2035:
            summary["2035"] += 1
        elif by <= 2040:
            summary["2040"] += 1
        else:
            summary["2045"] += 1
    return summary
