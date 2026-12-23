"""Padding Oracle на AES-CBC (атака Ваудена).

Уязвимость:
    Если сервер при расшифровке сообщения в режиме CBC сообщает, верен ли
    PKCS#7 подлож (padding) или нет, то можно расшифровать любой шифротекст
    блока за блоком, не зная ключа.

Алгоритм (по simplified Vaudenay):
    Для блока C[i] мы подменяем предыдущий блок C[i-1] (или IV для первого)
    так, чтобы расшифрованный последний байт имел вид 0x01, затем 0x02 0x02,
    и так далее. Каждый валидный ответ оракула открывает один байт
    промежуточного значения D(C[i]), а затем — байт открытого текста:
        P[i][j] = D(C[i])[j] XOR C[i-1][j]

Модуль содержит:
    * PaddingOracle — оракул проверки подложки;
    * encrypt() — шифрование сообщения;
    * attack() — полная атака с пошаговым отчётом для визуализации.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

BLOCK_SIZE = 16  # байт для AES


@dataclass
class ByteStep:
    """Один подбор байта при атаке на конкретную позицию."""
    position: int          # позиция байта в блоке (0..15, справа налево обрабатывается)
    pad_value: int         # ожидаемое значение подложки (0x01, 0x02, …)
    guess: int             # найденное значение модифицированного байта
    intermediate: int      # D(C[i])[position] = guess XOR pad_value
    plaintext_byte: int    # P[i][position] = intermediate XOR original_prev[position]


@dataclass
class BlockStep:
    """Этапы расшифровки одного блока."""
    block_index: int       # индекс блока в шифротексте
    byte_steps: List[ByteStep]
    decrypted_block: str   # расшифрованный блок (строка)


class PaddingOracle:
    """Оракул: возвращает True, если PKCS#7 padding расшифрованного текста верен."""

    def __init__(self, key: bytes):
        self.key = key
        self.queries = 0

    def query(self, iv: bytes, ciphertext: bytes) -> bool:
        """Проверяет padding для одной цепочки CBC: IV + ciphertext (один блок)."""
        self.queries += 1
        if len(ciphertext) % BLOCK_SIZE != 0 or len(iv) != BLOCK_SIZE:
            return False
        try:
            cipher = AES.new(self.key, AES.MODE_CBC, iv)
            plaintext = cipher.decrypt(ciphertext)
            unpad(plaintext, BLOCK_SIZE)
            return True
        except ValueError:
            return False


def encrypt(plaintext: bytes) -> dict:
    """Шифрует сообщение AES-CBC со случайным ключом и IV.

    Возвращает ключ, IV, шифротекст и список блоков — всё нужно для фронтенда
    и для последующей атаки (в учебных целях ключ раскрывается).
    """
    key = get_random_bytes(16)
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = pad(plaintext, BLOCK_SIZE)
    ciphertext = cipher.encrypt(padded)

    blocks = [
        ciphertext[i : i + BLOCK_SIZE].hex()
        for i in range(0, len(ciphertext), BLOCK_SIZE)
    ]

    return {
        "key": key.hex(),
        "iv": iv.hex(),
        "ciphertext": ciphertext.hex(),
        "plaintext": plaintext.decode("utf-8", errors="replace"),
        "blocks": blocks,
        "block_count": len(blocks),
    }


def attack(oracle: PaddingOracle, iv: bytes, ciphertext: bytes) -> dict:
    """Расшифровывает ciphertext через Padding Oracle атаку.

    Возвращает открытый текст и пошаговый отчёт по каждому блоку и каждому байту.
    """
    blocks = [
        ciphertext[i : i + BLOCK_SIZE]
        for i in range(0, len(ciphertext), BLOCK_SIZE)
    ]
    # all_blocks[0] = IV, all_blocks[1..] = шифротекстовые блоки
    all_blocks = [iv] + blocks

    decrypted_blocks: List[bytes] = []
    all_block_steps: List[dict] = []

    for block_idx in range(len(blocks), 0, -1):
        target = all_blocks[block_idx]
        original_prev = bytearray(all_blocks[block_idx - 1])

        prev = bytearray(BLOCK_SIZE)          # модифицируемый «предыдущий» блок
        intermediate = bytearray(BLOCK_SIZE)  # D(target)
        found = bytearray(BLOCK_SIZE)         # найденные байты открытого текста
        byte_steps: List[ByteStep] = []

        for byte_pos in range(BLOCK_SIZE - 1, -1, -1):
            pad_value = BLOCK_SIZE - byte_pos  # 0x01, 0x02, …

            # Настраиваем уже найденные байты (справа от текущей позиции),
            # чтобы подложка оставалась равной pad_value во всех известных позициях.
            # D(target)[known_pos] XOR prev[known_pos] == pad_value
            # => prev[known_pos] = intermediate[known_pos] XOR pad_value
            for known_pos in range(byte_pos + 1, BLOCK_SIZE):
                prev[known_pos] = intermediate[known_pos] ^ pad_value

            # Подбираем байт на текущей позиции.
            found_byte = None
            for guess in range(256):
                prev[byte_pos] = guess
                if oracle.query(bytes(prev), target):
                    found_byte = guess
                    break

            if found_byte is None:
                raise RuntimeError(
                    f"Oracle did not respond positively at block {block_idx}, byte {byte_pos}"
                )

            intermediate[byte_pos] = found_byte ^ pad_value
            found[byte_pos] = intermediate[byte_pos] ^ original_prev[byte_pos]

            byte_steps.append(
                ByteStep(
                    position=byte_pos,
                    pad_value=pad_value,
                    guess=found_byte,
                    intermediate=intermediate[byte_pos],
                    plaintext_byte=found[byte_pos],
                )
            )

        decrypted_blocks.insert(0, bytes(found))
        all_block_steps.append(
            {
                "block_index": block_idx - 1,
                "byte_steps": [
                    {
                        "position": bs.position,
                        "pad_value": bs.pad_value,
                        "guess": bs.guess,
                        "intermediate": bs.intermediate,
                        "plaintext_byte": bs.plaintext_byte,
                        "plaintext_char": chr(bs.plaintext_byte)
                        if 32 <= bs.plaintext_byte < 127
                        else ".",
                    }
                    for bs in byte_steps
                ],
                "decrypted_block": bytes(found).decode("utf-8", errors="replace"),
            }
        )

    plaintext_padded = b"".join(decrypted_blocks)
    pad_len = plaintext_padded[-1]
    plaintext = plaintext_padded[:-pad_len]

    return {
        "plaintext": plaintext.decode("utf-8", errors="replace"),
        "plaintext_hex": plaintext.hex(),
        "queries": oracle.queries,
        "blocks": all_block_steps,
    }
