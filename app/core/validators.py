import re


def validate_password_strength(password: str) -> str:
    if len(password) < 8:
        raise ValueError("La contraseña debe tener al menos 8 caracteres")

    if not re.search(r"[A-Z]", password):
        raise ValueError("La contraseña debe contener una mayuscula")

    if not re.search(r"[a-z]", password):
        raise ValueError("La contraseña debe contener una minuscula")

    if not re.search(r"\d", password):
        raise ValueError("La contraseña debe contener un numero")

    return password
