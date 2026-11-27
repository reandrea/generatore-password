# Generatore di password

A password, passphrase and PIN generator that runs entirely in your browser, designed as the sealed PIN envelope a bank sends you. Built with HTML, Tailwind CSS and plain JavaScript: no frameworks, no backend, no external requests.

## Features

- Random passwords from 6 to 128 characters, with upper case, lower case, digits and symbols, and options to drop ambiguous characters or brackets
- Diceware passphrases from Italian or English (EFF) word lists, with separator and capitalisation options
- PINs from 4 to 16 digits, skipping sequences like 1234 and repeats like 1111
- Entropy in bits, a strength meter and an estimate of how long a brute-force attack would take in three scenarios
- Hide the password behind a security tint, copy it, regenerate it with the Space bar
- Session history of the last 8 passwords you copied or regenerated, kept only in memory

## How it works

`src/js/crypto-engine.js` draws every random value from `crypto.getRandomValues` (the browser CSPRNG) and uses rejection sampling, so there is no modulo bias. Nothing is stored or sent anywhere.

## Development

```bash
npm install
npm run build:css
```

## License

MIT
