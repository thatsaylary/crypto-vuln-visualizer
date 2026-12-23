import { useState } from "react";
import { aesEncrypt, aesAttack } from "../api";

export default function AESPaddingOracle() {
  const [plaintext, setPlaintext] = useState("Secret message for padding oracle demo!");
  const [encrypted, setEncrypted] = useState(null);
  const [attacked, setAttacked] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleEncrypt = async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await aesEncrypt(plaintext);
      setEncrypted(result);
      setAttacked(null);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const handleAttack = async () => {
    if (!encrypted) return;
    setLoading(true);
    setError(null);
    try {
      const result = await aesAttack(encrypted.key, encrypted.iv, encrypted.ciphertext);
      setAttacked(result);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="vuln-card">
      <h2>Padding Oracle на AES-CBC</h2>
      <p className="desc">
        Если сервер при расшифровке сообщает, верен ли PKCS#7 подлож (padding)
        или нет, то можно расшифровать любой шифротекст блока за блоком, не зная
        ключа. Атака подменяет предыдущий блок (или IV) так, чтобы оракул
        подтверждал валидный подлож — байт за байтом восстанавливается
        промежуточное значение и открытый текст.
      </p>

      {error && <div className="error">Ошибка: {error}</div>}

      <div className="input-row">
        <label>Открытый текст:</label>
        <input
          type="text"
          value={plaintext}
          onChange={(e) => setPlaintext(e.target.value)}
          placeholder="введите текст"
        />
        <button
          className="btn btn-primary"
          onClick={handleEncrypt}
          disabled={loading}
        >
          {loading ? "…" : "Зашифровать (AES-CBC)"}
        </button>
      </div>

      {encrypted && (
        <>
          <div className="result">
            <h3>Зашифровано</h3>
            <div className="kv">
              <strong>Ключ:</strong>
              <span className="mono">{encrypted.key}</span>
            </div>
            <div className="kv">
              <strong>IV:</strong>
              <span className="mono">{encrypted.iv}</span>
            </div>
            <div className="kv">
              <strong>Шифротекст:</strong>
              <span className="mono">{encrypted.ciphertext}</span>
            </div>
            <div className="kv">
              <strong>Блоков:</strong> {encrypted.block_count}
            </div>
          </div>

          <button
            className="btn btn-secondary"
            onClick={handleAttack}
            disabled={loading || !!attacked}
          >
            {loading ? "…" : "Атаковать (Padding Oracle)"}
          </button>
          {attacked && (
            <div className="result">
              <h3>Результат атаки</h3>
              <div className="kv">
                <strong>Восстановленный текст:</strong>
                <span className="highlight">{attacked.plaintext}</span>
              </div>
              <div className="kv">
                <strong>Запросов к оракулу:</strong> {attacked.queries}
              </div>
              <h4>Блочная расшифровка:</h4>
              {attacked.blocks.map((block, i) => (
                <div key={i} className="block">
                  <h5>Блок {block.block_index}</h5>
                  <div className="byte-rows">
                    {block.byte_steps.map((bs) => (
                      <div key={bs.position} className="byte-row">
                        <span className="byte-box">{bs.plaintext_byte}</span>
                        <span className="byte-char">{bs.plaintext_char}</span>
                        <span className="byte-label">
                          позиция {bs.position}, подлож 0x{bs.pad_value.toString(16).padStart(2, "0")}
                        </span>
                      </div>
                    ))}
                  </div>
                  <div className="decrypted">
                    Расшифровано: <strong>"{block.decrypted_block}"</strong>
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}
