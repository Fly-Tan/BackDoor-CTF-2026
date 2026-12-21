export default function Home() {
  return (
    <main className="wrap-slide">
      <p className="wrap-eyebrow">Wrapped Studio</p>
      <h1 className="wrap-display">Make your<br />Wrapped card</h1>
      <p className="wrap-sub">
        Design a card in the Studio, preview it, then send it to a reviewer to publish.
      </p>

      <div className="wrap-row">
        <a className="wrap-pill" href="/studio">Open Card Studio ▶</a>
        <a className="wrap-pill wrap-pill--ghost" href="http://vault.wrapped.local:3001/">My Vault ↗</a>
      </div>
    </main>
  );
}
