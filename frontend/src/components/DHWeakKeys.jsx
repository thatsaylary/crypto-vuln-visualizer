import { useState } from "react";
import { dhGenerate, dhAttack } from "../api";

const WEAKNESS_OPTIONS = [
  { value: "small_order", label: "Малый порядок генератора" },
  { value: "g_eq_1", label: "g = 1" },
  { value: "g_eq_p_minus_1", label: "g = p − 1" },
];

export default function DHWeakKeys() {
  const [weaknessType, setWeaknessType] = useState("small_order");
  const [generated, setGenerated] = useState(null);
  const [attacked, setAttacked] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleGenerate = async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await dhGenerate(weaknessType);
      setGenerated(result);
      setAttacked(null);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const handleAttack = async () => {
    if (!generated) return;
    setLoading(true);
    setError(null);
    try {
      const result = await dhAttack(
        generated.p,
        generated.g,
        generated.public_a,
        generated.public_b
      );
      setAttacked(result);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="vuln-card">
      <h2>Слабые ключи Diffie–Hellman</h2>
      <p className="desc">
        Безопасность DH основана на трудности вычисления <i>g^(ab) mod p</i> из
        <i>g^a mod p</i> и <i>g^b mod p</i>. Если параметры подобраны плохо
        (<i>g = 1</i>, <i>g = p−1</i> или малый порядок <i>g</i>), возможных
        общих секретов становится всего несколько — их можно перебрать.
      </p>

      {error && <div className="error">Ошибка: {error}</div>}

      <div className="input-row">
        <label>Тип уязвимости:</label>
        <select
          value={weaknessType}
          onChange={(e) => setWeaknessType(e.target.value)}
        >
          {WEAKNESS_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        <button
          className="btn btn-primary"
          onClick={handleGenerate}
          disabled={loading}
        >
          {loading ? "…" : "Сгенерировать параметры и ключи"}
        </button>
      </div>

      {generated && (
        <>
          <div className="result">
            <h3>Параметры протокола</h3>
            <div className="kv">
              <strong>Простое p:</strong>
              <span className="mono">{generated.p}</span>
            </div>
            <div className="kv">
              <strong>Генератор g:</strong>
              <span className="mono">{generated.g}</span>
            </div>
            <div className="kv">
              <strong>Секрет Алисы a:</strong> {generated.private_a}
            </div>
            <div className="kv">
              <strong>Секрет Боба b:</strong> {generated.private_b}
            </div>
            <div className="kv">
              <strong>Публичный ключ Алисы A:</strong>
              <span className="mono">{generated.public_a}</span>
            </div>
            <div className="kv">
              <strong>Публичный ключ Боба B:</strong>
              <span className="mono">{generated.public_b}</span>
            </div>
            <div className="kv">
              <strong>Общий секрет (истинный):</strong>
              <span className="highlight">{generated.shared_secret}</span>
            </div>
            <div className="kv">
              <strong>Описание уязвимости:</strong> {generated.description}
            </div>
          </div>

          <button
            className="btn btn-secondary"
            onClick={handleAttack}
            disabled={loading || !!attacked}
          >
            {loading ? "…" : "Атаковать (подбор секрета)"}
          </button>
          {attacked && (
            <div className="result">
              <h3>Результат атаки</h3>
              <div className="kv">
                <strong>Возможных секретов:</strong>
                {attacked.subgroup_size}
              </div>
              <div className="kv">
                <strong>Список возможных секретов:</strong>
                <span className="mono">
                  {attacked.possible_secrets.join(", ")}
                </span>
              </div>
              <h4>Шаги атаки:</h4>
              <ol className="steps">
                {attacked.attack_steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ol>
            </div>
          )}
        </>
      )}
    </section>
  );
}
