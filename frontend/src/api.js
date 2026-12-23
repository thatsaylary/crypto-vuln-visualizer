const BASE_URL = "http://127.0.0.1:8000/api";

export async function rsaEncrypt(message, keySize = 1024) {
  const res = await fetch(`${BASE_URL}/rsa/encrypt`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message, key_size: keySize }),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function rsaAttack(ciphertext, e = 3) {
  const res = await fetch(`${BASE_URL}/rsa/attack`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ciphertext, e }),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function aesEncrypt(plaintext) {
  const res = await fetch(`${BASE_URL}/aes-padding-oracle/encrypt`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ plaintext }),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function aesAttack(key, iv, ciphertext) {
  const res = await fetch(`${BASE_URL}/aes-padding-oracle/attack`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ key, iv, ciphertext }),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function dhGenerate(weaknessType = "small_order", bits = 64) {
  const res = await fetch(`${BASE_URL}/dh/generate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ weakness_type: weaknessType, bits }),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

export async function dhAttack(p, g, publicA, publicB) {
  const res = await fetch(`${BASE_URL}/dh/attack`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ p, g, public_a: publicA, public_b: publicB }),
  });
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}
