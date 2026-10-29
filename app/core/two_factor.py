"""Logica pura del segundo factor (2FA, TOTP RFC 6238): sin HTTP ni base de datos.

Los endpoints y el login la usan para:
- generar el secreto TOTP, cifrarlo y descifrarlo (Fernet, TOTP_ENCRYPTION_KEY);
- armar la URI otpauth:// que muestra el QR;
- verificar un codigo con tolerancia de +-1 paso y anti-repeticion;
- generar, hashear y verificar los codigos de recuperacion.

Nada de este modulo loguea secretos, codigos ni la clave.
"""

import hashlib
import hmac
import re
import secrets
import time
from collections.abc import Callable

import pyotp
from cryptography.fernet import Fernet, InvalidToken

from app.core.exceptions import TwoFactorSecretUnreadable

TOTP_ISSUER = "Discordia"
TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
# Pasos aceptados alrededor del actual: tolera +-30 s de desfase del reloj del telefono.
TOTP_VALID_WINDOW = 1
# Un setup sin confirmar vence: pasado este plazo hay que volver a empezar.
SETUP_PENDING_TTL_SECONDS = 10 * 60
# Vida del mfa_token: el tiempo para ingresar el codigo despues de la contrasena.
MFA_TOKEN_EXPIRE_SECONDS = 5 * 60

RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_GROUPS = 4
RECOVERY_CODE_GROUP_LENGTH = 4
# Sin 0/O, 1/I/L: se leen y se tipean sin confundirlos.
RECOVERY_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

# Reloj inyectable (segundos desde epoch), para poder testear los pasos de tiempo.
Clock = Callable[[], float]

_TOTP_CODE_RE = re.compile(rf"^\d{{{TOTP_DIGITS}}}$")


async def get_clock() -> Clock:
    """Reloj del 2FA (segundos desde epoch), como dependencia de FastAPI. Los tests
    lo reemplazan con app.dependency_overrides para simular el paso del tiempo. Es
    async para que FastAPI no lo corra en un thread aparte."""
    return time.time


def looks_like_totp_code(code: str) -> bool:
    """Si el codigo tiene forma de TOTP (6 digitos, ignorando espacios). Si no, en el
    login se lo trata como codigo de recuperacion."""
    return isinstance(code, str) and bool(_TOTP_CODE_RE.match(code.replace(" ", "")))


# --------------------------------------------------------------- secreto TOTP ---

def generate_totp_secret() -> str:
    """Secreto nuevo en base32 (32 caracteres = 160 bits, lo que recomienda RFC 4226)."""
    return pyotp.random_base32()


def _fernet(key: str | None) -> Fernet:
    if key is None:
        # Import diferido: el modulo se puede usar (y testear) pasando la clave.
        from app.core.config import settings

        key = settings.totp_encryption_key
    return Fernet(key.encode("utf-8"))


def encrypt_secret(secret: str, key: str | None = None) -> str:
    """Cifra el secreto con la clave de la config (o la que se pase)."""
    return _fernet(key).encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_secret(encrypted: str, key: str | None = None) -> str:
    """Descifra el secreto. Con otra clave, o un valor alterado, lanza
    TwoFactorSecretUnreadable (sin detalles: no hay nada util que mostrar)."""
    try:
        return _fernet(key).decrypt(encrypted.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        raise TwoFactorSecretUnreadable() from None


def build_otpauth_uri(secret: str, account_name: str) -> str:
    """URI otpauth://totp/Discordia:<email>?secret=...&issuer=Discordia para el QR."""
    return pyotp.TOTP(
        secret, digits=TOTP_DIGITS, interval=TOTP_PERIOD_SECONDS
    ).provisioning_uri(name=account_name, issuer_name=TOTP_ISSUER)


# ------------------------------------------------------------ verificacion ---

def time_step(at: float) -> int:
    """Paso TOTP de un instante: cuantos periodos de 30 s pasaron desde epoch."""
    return int(at // TOTP_PERIOD_SECONDS)


def verify_totp(
    secret: str,
    code: str,
    *,
    last_used_step: int | None,
    clock: Clock = time.time,
) -> int | None:
    """Verifica un codigo TOTP y devuelve el paso de tiempo que lo acepto, o None.

    - Acepta el paso actual y +-TOTP_VALID_WINDOW (el anterior y el siguiente).
    - Anti-repeticion: un codigo de un paso <= last_used_step se rechaza. Quien llama
      guarda el paso devuelto como nuevo last_used_step (con un UPDATE condicional,
      para que dos requests simultaneos con el mismo codigo no pasen los dos).
    - Un formato invalido (letras, largo incorrecto) devuelve None, sin excepciones.
    """
    normalized = code.replace(" ", "") if isinstance(code, str) else ""
    if not _TOTP_CODE_RE.match(normalized):
        return None

    totp = pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_PERIOD_SECONDS)
    current = time_step(clock())
    # De mas nuevo a mas viejo: si un codigo coincidiera con dos pasos (1 en 10^6),
    # se usa el mas nuevo que no este gastado.
    for step in range(current + TOTP_VALID_WINDOW, current - TOTP_VALID_WINDOW - 1, -1):
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), normalized):
            return step
    return None


# ------------------------------------------------------ codigos de recuperacion ---
#
# Por que SHA-256 y no bcrypt: cada codigo tiene 16 caracteres al azar (secrets) de un
# alfabeto de 31 simbolos, unos 79 bits de entropia. Con eso, adivinarlo por fuerza
# bruta es inviable aun con la base filtrada y un hash rapido (2^79 intentos), asi que
# el costo de bcrypt no agrega seguridad. A la vez, un hash deterministico permite
# buscar el codigo por igualdad en la base (UNIQUE sobre code_hash), como ya se hace
# con los refresh tokens; con bcrypt (sal aleatoria) habria que probar los 10 uno por
# uno. Las contrasenas, que eligen las personas y tienen poca entropia, siguen con
# bcrypt.

def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """`count` codigos distintos, legibles: XXXX-XXXX-XXXX-XXXX."""
    codes: set[str] = set()
    while len(codes) < count:
        raw = "".join(
            secrets.choice(RECOVERY_CODE_ALPHABET)
            for _ in range(RECOVERY_CODE_GROUPS * RECOVERY_CODE_GROUP_LENGTH)
        )
        codes.add(
            "-".join(
                raw[i : i + RECOVERY_CODE_GROUP_LENGTH]
                for i in range(0, len(raw), RECOVERY_CODE_GROUP_LENGTH)
            )
        )
    return list(codes)


def normalize_recovery_code(code: str) -> str | None:
    """Mayusculas y sin guiones ni espacios. None si no tiene el formato de un codigo."""
    if not isinstance(code, str):
        return None
    normalized = code.upper().replace("-", "").replace(" ", "")
    if len(normalized) != RECOVERY_CODE_GROUPS * RECOVERY_CODE_GROUP_LENGTH:
        return None
    if any(char not in RECOVERY_CODE_ALPHABET for char in normalized):
        return None
    return normalized


def hash_recovery_code(code: str) -> str:
    """SHA-256 (hex, 64 caracteres) del codigo normalizado: es lo unico que se guarda."""
    normalized = normalize_recovery_code(code)
    if normalized is None:
        raise ValueError("Formato de codigo de recuperacion invalido.")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def verify_recovery_code(code: str, code_hash: str) -> bool:
    """Compara en tiempo constante. Un formato invalido es False, sin excepciones."""
    normalized = normalize_recovery_code(code)
    if normalized is None:
        return False
    candidate = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate, code_hash)
