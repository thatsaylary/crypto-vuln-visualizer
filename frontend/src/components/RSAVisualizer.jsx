import { useState } from "react";
import { rsaEncrypt, rsaAttack } from "../api";

export default function RSAVisualizer() {
  const [message, setMessage] = useState("hello");
  const [encrypted, setEncrypted] = useState(null);
  const [attacked, setAttacked] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleEncrypt = async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await rsaEncrypt(message);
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
      const result = await rsaAttack(encrypted.ciphertext, encrypted.e);
      setAttacked(result);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="vuln-card">
      <h2>RSA с малой открытой экспонентой (e = 3)</h2>
      <p className="desc">
        Если сообщение <i>m</i> достаточно мало, чтобы <i>m³ &lt; n</i>, то
        шифротекст <i>c = m³ mod n = m³</i> вычисляется без взятия по модулю.
        Атакующий может просто извлечь кубический корень из <i>c</i> и
        восстановить сообщение без закрытого ключа.
      </p>

      {error && <div className="error">Ошибка: {error}</div>}

      <div className="input-row">
        <label>Сообщение:</label>
        <input
          type="text"
          value={message}
          onChange={(e) => setMessage(e.target.value)}
          placeholder="введите текст (до ~40 символов)"
        />
        <button
          className="btn btn-primary"
          onClick={handleEncrypt}
          disabled={loading}
        >
          {loading ? "…" : "Зашифровать (RSA, e=3)"}
        </button>
      </div>

      {encrypted && (
        <>
          <div className="result">
            <h3>Результат шифрования</h3>
            <div className="kv">
              <strong>Шифротекст c:</strong>
              <span className="mono">{encrypted.ciphertext}</span>
            </div>
            <div className="kv">
              <strong>Экспонента e:</strong> {encrypted.e}
            </div>
            <div className="kv">
              <strong>Модуль n:</strong>
              <span className="mono">{encrypted.n}</span>
            </div>
          </div>

          <div className="result">
            <h3>Пошаговый процесс</h3>
            <ol className="steps">
              {encrypted.steps.map((s, i) => (
                <li key={i}>
                  <b>{s.step}:</b> {s.detail}
                </li>
              ))}
            </ol>
          </div>

          <button
            className="btn btn-secondary"
            onClick={handleAttack}
            disabled={loading || !!attacked}
          >
            {loading ? "…" : "Атаковать (кубический корень)"}
          </button>
          {attacked && (
            <div className="result">
              <h3>Результат атаки</h3>
              <div className="kv">
                <strong>Восстановленное сообщение:</strong>
                <span className="highlight">{attacked.message}</span>
              </div>
              <h4>Шаги атаки:</h4>
              <ol className="steps">
                {attacked.steps.map((s, i) => (
                  <li key={i}>
                    <b>{s.step}:</b> {s.detail}
                  </li>
                ))}
              </ol>
            </div>
          )}
        </>
      )}
    </section>
  );
}
