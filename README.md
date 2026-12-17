# Password Strength Analyzer

A modern, privacy-first cybersecurity web application that evaluates password strength in real time and generates cryptographically secure random passwords — running **100% locally in your browser** with zero backend calls and zero external dependencies.

![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/Vanilla%20JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![Privacy](https://img.shields.io/badge/Privacy-100%25%20Client--Side-10b981?style=for-the-badge)

---

## Project Description

**Password Strength Analyzer** helps users understand why certain passwords fail quickly against modern cracking attacks and how to construct resilient credentials. Rather than relying on superficial character-count checks alone, the analyzer computes effective cryptographic entropy, estimates offline GPU brute-force crack times, detects disguised leetspeak dictionary words, flags keyboard/numeric sequences, and catches repeated character patterns.

Because security tools must never put user credentials at risk, every calculation executes strictly inside the browser's JavaScript runtime. No passwords are ever transmitted, logged, or saved to `localStorage` or cookies.

---

## Features

### 1. Real-Time Password Analyzer
- **Instant Diagnostics:** Live strength evaluation as you type or paste.
- **Five Strength Levels:** `Very Weak`, `Weak`, `Medium`, `Strong`, and `Very Strong` with a smooth color-coded progress meter.
- **Genuine Security Metrics:** Real-time score (`0–100`), effective entropy (bits), estimated crack time (based on `10^10` guesses/sec offline GPU benchmark), and length vs. unique character ratio.
- **Show / Hide Toggle:** Accessible password visibility switch.
- **Copy & Reset Controls:** One-click password copy with clipboard fallback and full state reset.

### 2. 8-Point Security Checklist
Evaluates passwords against core security criteria:
- Minimum **8 characters**
- Minimum **12 characters** for stronger security
- **Uppercase letters** (`A–Z`)
- **Lowercase letters** (`a–z`)
- **Numbers** (`0–9`)
- **Special characters** (`!@#$...`)
- **Common password patterns** (dictionary words, leetspeak variants like `P@ssw0rd`, keyboard walks like `qwerty`, sequential runs like `1234`, and common 4-digit years)
- **Repeated characters** (consecutive runs like `aaa`, repeating blocks like `ababab`, and low character diversity)

### 3. Cryptographically Secure Password Generator
- Powered by `window.crypto.getRandomValues()` with rejection sampling (zero modulo bias) and Fisher–Yates shuffling.
- Custom password length (`6` to `64` characters) via synchronized slider, numeric input, and `−` / `+` buttons.
- Toggles for **Uppercase**, **Lowercase**, **Numbers**, and **Symbols** (with guardrails preventing zero active character sets).
- Instant strength preview, **Copy**, **Regenerate**, and **Analyze** (send directly to the analyzer dashboard) actions.

### 4. Security Recommendations & Responsive Dark UI
- Practical security best practices section.
- Cyberpunk-inspired dark navy UI with blue/purple gradients, glassmorphism cards, mobile-first navigation, and full keyboard accessibility.

---

## Technologies Used

- **HTML5** — Semantic structure, accessible ARIA attributes, and inline vector SVG icons
- **CSS3** — Custom properties, CSS Grid & Flexbox, glassmorphism (`backdrop-filter`), responsive mobile-first breakpoints, and reduced-motion support
- **Vanilla JavaScript (ES6+)** — Modular client-side entropy engine, pattern detection, Web Crypto API (`crypto.getRandomValues()`), and Clipboard API with legacy fallback
- **Zero External Dependencies** — Works completely offline without frameworks, CDNs, or API keys

---

## Installation Instructions

1. **Clone the repository**
   ```bash
   git clone https://github.com/your-username/password-strength-analyzer.git
   ```
2. **Navigate to the project directory**
   ```bash
   cd password-strength-analyzer
   ```
3. **Run the application**
   - **Option A:** Open `index.html` directly in any modern web browser.
   - **Option B:** Serve locally with a static file server (e.g., Python or VS Code Live Server):
     ```bash
     python -m http.server 8080
     ```
     Then visit `http://localhost:8080` in your browser.

---

## Screenshots

> Add screenshots of your running application to a `screenshots/` folder and update the paths below before publishing on GitHub.

| Analyzer Dashboard | Password Generator & Checklist |
| :---: | :---: |
| ![Analyzer Dashboard Screenshot](screenshots/analyzer-dashboard.png) | ![Password Generator Screenshot](screenshots/password-generator.png) |

---

## Future Improvements

- **Passphrase Generator Mode:** Diceware-style multi-word passphrase generation with custom separators.
- **Exclude Ambiguous Characters Option:** Toggle to omit visually similar characters (`0`, `O`, `l`, `1`, `I`).
- **Offline Breach Check (k-Anonymity):** Optional opt-in integration using SHA-1 prefix k-anonymity so full passwords are never exposed.
- **Export Security Report:** Downloadable local summary of password policy compliance for educational demos.

---

## Author

**Md Tausif**
- GitHub: [@your-username](https://github.com/your-username)
- LinkedIn: [Your LinkedIn Profile](https://linkedin.com/in/your-profile)

---

*Built as a clean, privacy-first cybersecurity portfolio project.*
