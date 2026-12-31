# PocketVault (Device-Only iPhone 15 Plus Password App)

**PocketVault** is a zero-sync, offline-first password manager designed specifically for **iPhone 15 Plus**. All entries stay **encrypted strictly on your phone** — there is no backend, no account, no cloud sync, and no external network requests (`connect-src 'none'`).

## Security Design
- **Encryption:** `AES-256-GCM` with a fresh random 12-byte IV on every save.
- **Key Derivation:** `PBKDF2-SHA256` (`210,000` iterations) with a random 16-byte salt.
- **Zero Network Access:** Strict Content Security Policy (`connect-src 'none'`) and zero external CDNs/fonts/analytics.
- **Password Generator:** Cryptographically secure (`crypto.getRandomValues` with rejection sampling) — random passwords and diceware-style passphrases.
- **Local Backups:** Export/import an already-encrypted `.json` file to **Files → On My iPhone**.

## How to Put It on Your iPhone 15 Plus (Zero Sync)

Because iOS Safari requires **HTTPS** (one time) to enable Web Crypto encryption and offline Home Screen installation:

1. Serve this folder over HTTPS once (for example, push it as a static **GitHub Pages** site — only the *app files* are hosted; your passwords are **never** uploaded anywhere).
2. Open the HTTPS link in **Safari** on your **iPhone 15 Plus**.
3. Tap **Share → Add to Home Screen → Add**.
4. Open **PocketVault** from your Home Screen. It caches itself locally via Service Worker and works completely offline (even in Airplane Mode).
5. Create your Master Password. Remember it — because there is no server, a forgotten master password cannot be reset.

## Tip for iPhone Storage Safety
- Always open PocketVault from the **Home Screen icon** (not just a Safari tab) so iOS protects its local storage from automatic 7-day cleanup.
- Periodically tap **Settings → Export Encrypted Backup** and save the `.json` file to **Files → On My iPhone**.
