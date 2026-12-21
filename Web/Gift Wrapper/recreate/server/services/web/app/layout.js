import './globals.css';

export const metadata = {
  title: 'Wrapped Studio',
  description: 'Design, preview and publish your Wrapped cards.',
};

const VAULT_URL = 'http://vault.wrapped.local:3001/';

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>
        <header className="wrap-nav">
          <a className="wrap-brand" href="/">◆ Wrapped<span>Studio</span></a>
          <nav className="wrap-navrow">
            <a className="wrap-navlink" href="/">Home</a>
            <a className="wrap-navlink" href="/studio">Card Studio</a>
            <a className="wrap-navlink" href={VAULT_URL}>My Vault ↗</a>
          </nav>
        </header>
        {children}
        <footer className="wrap-footer">
          <span>◆ Wrapped</span>
          <span>Studio renders previews in a sandbox — isolated from your private Vault for safety.</span>
        </footer>
      </body>
    </html>
  );
}
