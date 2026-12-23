import { useState } from "react";
import RSAVisualizer from "./components/RSAVisualizer";
import AESPaddingOracle from "./components/AESPaddingOracle";
import DHWeakKeys from "./components/DHWeakKeys";
import "./App.css";

const TABS = [
  { id: "rsa", label: "RSA с малой экспонентой" },
  { id: "aes", label: "Padding Oracle (AES-CBC)" },
  { id: "dh", label: "Слабые ключи Diffie–Hellman" },
];

export default function App() {
  const [activeTab, setActiveTab] = useState("rsa");

  return (
    <div className="app">
      <header>
        <h1>🔐 Визуализатор уязвимостей криптографических протоколов</h1>
        <p>
          Наглядная демонстрация атак на RSA с малой экспонентой, Padding Oracle
          на AES-CBC и слабые ключи Diffie–Hellman
        </p>
      </header>

      <nav className="tabs">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            className={`tab ${activeTab === tab.id ? "active" : ""}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      <main>
        {activeTab === "rsa" && <RSAVisualizer />}
        {activeTab === "aes" && <AESPaddingOracle />}
        {activeTab === "dh" && <DHWeakKeys />}
      </main>

      <footer>
        Учебный проект &nbsp;·&nbsp; Python (pycryptodome) + FastAPI + React +
        Vite &nbsp;·&nbsp; 2026
      </footer>
    </div>
  );
}
