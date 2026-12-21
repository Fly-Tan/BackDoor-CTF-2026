export default function Report({ params }) {
  return (
    <main className="wrap-slide">
      <p className="wrap-eyebrow">Wrapped Studio · Submission</p>
      <h1 className="wrap-display">Review<br />Ticket</h1>
      <p className="wrap-sub">
        Your preview has been queued for an admin reviewer.
      </p>
      <div className="wrap-card wrap-card--bright">
        <p className="wrap-eyebrow" style={{ color: 'inherit' }}>Ticket ID</p>
        <p className="wrap-stat" style={{ fontSize: 'clamp(2rem, 8vw, 5rem)', wordBreak: 'break-all' }}>{params.id}</p>
        <p style={{ fontWeight: 800, margin: 0 }}>Status: queued</p>
      </div>
    </main>
  );
}
