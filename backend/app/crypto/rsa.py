"""RSA с малой публичной экспонентой (e = 3).

Уязвимость:
    Если открытая экспонента e мала (например, e = 3) и исходное сообщение m
    достаточно короткое, чтобы m ** e < n, то шифротекст
        c = m ** e mod n = m ** e
    вычисляется *без* взятия по модулю n. В этом случае можно восстановить m,
    просто извлекая e-ый корень из c — закрытый ключ не нужен.

Модуль содержит:
    * генерацию «уязвимого» RSA ключевогоonda с e = 3;
    * функцию шифрования с пошаговой фиксацией состояния;
    * функцию атаки — извлечение кубического корня из шифротекста.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from Crypto.PublicKey import RSA
from Crypto.Util.number import bytes_to_long, long_to_bytes


@dataclass
class Step:
    """Один этап выполнения алгоритма с текстовым описанием для фронтенда."""
    step: str
    detail: str


def icbrt(n: int) -> int:
    """Целочисленный кубический корень (округление вниз) методом бинарного поиска."""
    if n < 0:
        raise ValueError("n must be non-negative")
    lo, hi = 0, n
    while lo <= hi:
        mid = (lo + hi) // 2
        cube = mid ** 3
        if cube == n:
            return mid
        if cube < n:
            lo = mid + 1
        else:
            hi = mid - 1
    return hi


def generate_weak_keys(key_size: int = 1024):
    """Генерирует RSA пару с малой открытой экспонентой e = 3.

    Возвращает (public_key, private_key).
    """
    key = RSA.generate(key_size, e=3)
    return key.publickey(), key


def encrypt(message: bytes, public_key) -> dict:
    """Шифрует сообщение через RSA (e = 3) и возвращает пошаговый отчёт.

    Raises ValueError, если сообщение слишком длинное для ключа.
    """
    n = public_key.n
    e = public_key.e  # всегда 3
    m = bytes_to_long(message)
    if m >= n:
        raise ValueError("Message too long for this key size")

    c = pow(m, e, n)

    steps: List[Step] = [
        Step("1. Сообщение → число", f"m = bytes_to_long({message!r}) = {m}"),
        Step("2. Публичная экспонента", f"e = {e} (малая)"),
        Step("3. Модуль n", f"n = {n}"),
        Step("4. Шифрование", f"c = m^e mod n = {m}^{e} mod {n} = {c}"),
        Step("5. Шифротекст", f"c = {c}"),
    ]

    return {
        "ciphertext": c,
        "e": e,
        "n": n,
        "message_length": len(message),
        "steps": [{"step": s.step, "detail": s.detail} for s in steps],
    }


def attack(ciphertext: int, e: int = 3) -> dict:
    """Атака на RSA с малой экспонентой: извлекает e-ый корень из c.

    Если c = m ** e (без mod n), корень даёт m напрямую.
    """
    if e != 3:
        raise ValueError("This attack implementation supports e = 3")

    m = icbrt(ciphertext)
    message = long_to_bytes(m)

    steps: List[Step] = [
        Step("1. Наблюдение", "m^e < n, поэтому c = m^e (без взятия по модулю n)"),
        Step("2. Восстановление m", f"m = ⌊c^(1/{e})⌋ = корень^{e} из {ciphertext} = {m}"),
        Step("3. Число → байты", f"message = long_to_bytes({m}) = {message!r}"),
    ]

    return {
        "message": message.decode("utf-8", errors="replace"),
        "m": m,
        "steps": [{"step": s.step, "detail": s.detail} for s in steps],
    }
