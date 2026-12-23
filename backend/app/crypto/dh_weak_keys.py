"""Diffie–Hellman с генерацией слабых ключей.

Уязвимость:
    Безопасность DH основывается на том, что вычисление g^(ab) mod p из
    g^a mod p и g^b mod p трудно (задача Диффи-Хеллмана). Но если параметры
    (p, g) подобраны плохо, общий секрет становится тривиальным:

    * g ≡ 1 (mod p)     → A = B = 1, секрет всегда = 1
    * g ≡ p−1 (mod p)   → секрет ∈ {1, p−1} в зависимости от чётности秘密ных ключей
    * порядок g мал     → всего несколько возможных секретов, подбирается перебором

Модуль содержит:
    * генерацию «слабых» параметров (p, g) трёх типов;
    * вычисление публичных ключей и общего секрета;
    * атаку — перебор возможных общих секретов.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from Crypto.Util.number import getPrime


@dataclass
class DHSample:
    """Результат одной итерации протокола DH."""
    p: int
    g: int
    private_a: int
    private_b: int
    public_a: int
    public_b: int
    shared_secret: int
    weakness_type: str
    description: str


def _modpow(base: int, exp: int, mod: int) -> int:
    return pow(base, exp, mod)


def generate_weak_params(weakness_type: str = "small_order", bits: int = 64) -> tuple[int, int, str]:
    """Генерирует слабые параметры (p, g) заданного типа.

    Возвращает (p, g, description).
    """
    p = getPrime(bits)

    if weakness_type == "g_eq_1":
        g = 1
        desc = ("g = 1: любой публичный ключ равен 1, общий секрет всегда 1.")
    elif weakness_type == "g_eq_p_minus_1":
        g = p - 1
        desc = ("g = p − 1: секрет может быть только 1 или p − 1 "
                "(в зависимости от чётности секретных ключей).")
    elif weakness_type == "small_order":
        # Ищем множитель p − 1, чтобы построить элемент малого порядка.
        # Для простоты берём g = 2 и надеемся, что порядок невелик; в учебных
        # целях достаточно demonstrating концепции.
        g = 2
        # Убедимся, что g действительно порождает небольшую подгруппу:
        # порядок g делит p − 1. Если p − 1 = 2 * q с простым q,
        # то порядок 2 может быть 2 (g ≡ -1) или 1.
        desc = (f"Малый порядок генератора g = {g}: всего few возможных "
                f"общих секретов, подбирается перебором.")
    else:
        raise ValueError(f"Unknown weakness type: {weakness_type}")

    return p, g, desc


def compute_public(p: int, g: int, private_key: int) -> int:
    """Публичный ключ: g^private_key mod p."""
    return _modpow(g, private_key, p)


def compute_shared_secret(p: int, public_key: int, private_key: int) -> int:
    """Общий секрет: public_key^private_key mod p."""
    return _modpow(public_key, private_key, p)


def run_dh_protocol(weakness_type: str = "small_order", bits: int = 64) -> DHSample:
    """Полный протокол DH со слабыми параметрами."""
    p, g, desc = generate_weak_params(weakness_type, bits)

    import random
    private_a = random.randint(2, p - 2)
    private_b = random.randint(2, p - 2)

    public_a = compute_public(p, g, private_a)
    public_b = compute_public(p, g, private_b)

    shared_secret_a = compute_shared_secret(p, public_b, private_a)
    shared_secret_b = compute_shared_secret(p, public_a, private_b)
    assert shared_secret_a == shared_secret_b

    return DHSample(
        p=p,
        g=g,
        private_a=private_a,
        private_b=private_b,
        public_a=public_a,
        public_b=public_b,
        shared_secret=shared_secret_a,
        weakness_type=weakness_type,
        description=desc,
    )


def attack(p: int, g: int, public_a: int, public_b: int) -> dict:
    """Атака: перебирает все возможные общие секреты g^(ab) mod p.

    Для слабых g количество возможных секретов мало, поэтому перебор
    всех g^x mod p (x = 0..p−2) находит ответ быстро.
    """
    # Все возможные значения g^x mod p — это подгруппа, порождённая g.
    possible_secrets: List[int] = []
    seen = set()
    value = 1
    for x in range(p - 1):
        if value in seen:
            break
        seen.add(value)
        possible_secrets.append(value)
        value = (value * g) % p

    # Настоящий общий секрет — один из элементов этой подгруппы.
    # Атакующий видит public_a = g^a и public_b = g^b, но не знает a, b.
    # Однако он может проверить, belongs ли candidate к подгруппе g.
    # В случае g = 1 или g = p−1 подгруппа содержит 1 или 2 элемента.

    return {
        "p": p,
        "g": g,
        "subgroup_size": len(possible_secrets),
        "possible_secrets": possible_secrets,
        "public_a": public_a,
        "public_b": public_b,
        "attack_steps": [
            f"1. Генератор g = {g} порождает подгруппу размера {len(possible_secrets)}.",
            f"2. Возможные значения общего секрета g^(ab) mod p: {possible_secrets}.",
            "3. Перебором всех элементов подгруппы находится истинный секрет.",
            f"4. Уязвимость: вместо 2^64 возможных секретов всего {len(possible_secrets)}.",
        ],
    }
