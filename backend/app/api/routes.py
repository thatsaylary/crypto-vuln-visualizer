"""REST API для визуализатора уязвимостей криптографических протоколов.

Эндпоинты:
    POST /api/rsa/encrypt          — шифрование RSA с малой экспонентой e=3
    POST /api/rsa/attack           — атака: извлечение кубического корня
    POST /api/aes-padding-oracle/encrypt — шифрование AES-CBC (с оракулом)
    POST /api/aes-padding-oracle/attack  — атака Padding Oracle
    POST /api/dh/generate          — генерация слабых DH параметров
    POST /api/dh/attack            — атака на слабые ключи DH
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import List, Optional

from app.crypto import rsa as rsa_mod
from app.crypto import aes_padding_oracle as pad_mod
from app.crypto import dh_weak_keys as dh_mod

router = APIRouter()


# ---------------------------------------------------------------------------
# RSA с малой экспонентой
# ---------------------------------------------------------------------------

class RSAEncryptRequest(BaseModel):
    message: str = Field(..., description="Сообщение для шифрования (до ~40 байт)")
    key_size: int = Field(1024, ge=512, le=2048, description="Размер ключа в битах")


class RSAEncryptResponse(BaseModel):
    ciphertext: int
    e: int
    n: int
    steps: List[dict]


class RSAAttackRequest(BaseModel):
    ciphertext: int
    e: int = Field(3, ge=2, le=16)


class RSAAttackResponse(BaseModel):
    message: str
    m: int
    steps: List[dict]


@router.post("/rsa/encrypt", response_model=RSAEncryptResponse)
def rsa_encrypt(req: RSAEncryptRequest):
    try:
        public_key, _ = rsa_mod.generate_weak_keys(req.key_size)
        result = rsa_mod.encrypt(req.message.encode("utf-8"), public_key)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/rsa/attack", response_model=RSAAttackResponse)
def rsa_attack(req: RSAAttackRequest):
    try:
        return rsa_mod.attack(req.ciphertext, req.e)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------------------------------------------------------------------
# Padding Oracle на AES-CBC
# ---------------------------------------------------------------------------

class AESEncryptRequest(BaseModel):
    plaintext: str = Field(..., description="Открытый текст для шифрования")


class AESEncryptResponse(BaseModel):
    key: str
    iv: str
    ciphertext: str
    plaintext: str
    blocks: List[str]
    block_count: int


class AESAttackRequest(BaseModel):
    key: str
    iv: str
    ciphertext: str


class AESAttackResponse(BaseModel):
    plaintext: str
    plaintext_hex: str
    queries: int
    blocks: List[dict]


@router.post("/aes-padding-oracle/encrypt", response_model=AESEncryptResponse)
def aes_encrypt(req: AESEncryptRequest):
    result = pad_mod.encrypt(req.plaintext.encode("utf-8"))
    return result


@router.post("/aes-padding-oracle/attack", response_model=AESAttackResponse)
def aes_attack(req: AESAttackRequest):
    try:
        key = bytes.fromhex(req.key)
        iv = bytes.fromhex(req.iv)
        ciphertext = bytes.fromhex(req.ciphertext)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid hex encoding: " + str(exc))

    oracle = pad_mod.PaddingOracle(key)
    try:
        return pad_mod.attack(oracle, iv, ciphertext)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------------------------------------------------------------------
# Diffie–Hellman со слабыми ключами
# ---------------------------------------------------------------------------

class DHGenerateRequest(BaseModel):
    weakness_type: str = Field("small_order", description="small_order | g_eq_1 | g_eq_p_minus_1")
    bits: int = Field(64, ge=32, le=128, description="Размер простого p в битах")


class DHGenerateResponse(BaseModel):
    p: int
    g: int
    private_a: int
    private_b: int
    public_a: int
    public_b: int
    shared_secret: int
    weakness_type: str
    description: str


class DHAttackRequest(BaseModel):
    p: int
    g: int
    public_a: int
    public_b: int


class DHAttackResponse(BaseModel):
    p: int
    g: int
    subgroup_size: int
    possible_secrets: List[int]
    public_a: int
    public_b: int
    attack_steps: List[str]


@router.post("/dh/generate", response_model=DHGenerateResponse)
def dh_generate(req: DHGenerateRequest):
    sample = dh_mod.run_dh_protocol(req.weakness_type, req.bits)
    return {
        "p": sample.p,
        "g": sample.g,
        "private_a": sample.private_a,
        "private_b": sample.private_b,
        "public_a": sample.public_a,
        "public_b": sample.public_b,
        "shared_secret": sample.shared_secret,
        "weakness_type": sample.weakness_type,
        "description": sample.description,
    }


@router.post("/dh/attack", response_model=DHAttackResponse)
def dh_attack(req: DHAttackRequest):
    return dh_mod.attack(req.p, req.g, req.public_a, req.public_b)
