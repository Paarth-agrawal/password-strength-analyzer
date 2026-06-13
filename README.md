# 🔐 Password Strength Analyzer

A client-side tool that evaluates password strength, checks requirements, suggests stronger alternatives, and prevents password reuse — all without sending any data to a server.

## Features

- **Strength Meter** — Visual bar (Very Weak → Very Strong) with colour coding
- **Entropy Calculation** — Shows bits of entropy based on character pool and length
- **Crack-Time Estimate** — How long a fast offline attack would take
- **Requirements Checklist** — Live feedback on 8 criteria (length, uppercase, lowercase, numbers, special chars, 16+ chars, not a common password, no repeated patterns)
- **Stronger Alternatives** — Generates 4 cryptographically random passwords (Web Crypto API), each 20 characters long with mixed character sets, with one-click copy
- **Password Reuse Checker** — Hashes previous passwords with SHA-256 locally (never leaves your browser) and warns if you reuse one

## Tech Stack

| Layer | Choice |
|-------|--------|
| HTML  | Semantic HTML5 |
| CSS   | Custom properties, no framework |
| JS    | Vanilla ES2020+, Web Crypto API |

No build step, no dependencies, no server required.

## Getting Started

### Option 1 — Open directly
Just double-click `index.html` in your file manager.

### Option 2 — Local dev server (recommended)
```bash
# Python 3
python3 -m http.server 3000

# Node.js (npx)
npx serve .
```
Then open `http://localhost:3000`.

## Project Structure

```
password-strength-analyzer/
├── index.html      # Markup and layout
├── style.css       # All styles (dark theme, CSS variables)
├── analyzer.js     # All logic (scoring, entropy, generator, history)
└── README.md       # This file
```

## How Scoring Works

Strength is based on **entropy** (bits = log₂(pool^length)):

| Entropy  | Score       |
|----------|-------------|
| < 28 bit | Very Weak   |
| 28–35    | Weak        |
| 36–59    | Fair        |
| 60–79    | Strong      |
| 80+      | Very Strong |

Common passwords and repeated patterns reduce the score by 1 level.

## Privacy

- All analysis is 100% client-side
- Password reuse history is stored as SHA-256 hashes in `localStorage`
- No network requests are made

## License

MIT
