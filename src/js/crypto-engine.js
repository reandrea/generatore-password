/**
 * CryptoEngine: Zero-dependency, standards-compliant cryptographic utilities.
 * Built strictly on the native W3C Web Crypto API (CSPRNG & SubtleCrypto).
 * Focused exclusively on passwords, passphrases and secure PINs.
 */

import { WORDLIST_IT, WORDLIST_EN } from './wordlists.js';

export const CHARSETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?~'
};

export const AMBIGUOUS_CHARS = new Set(['0', 'O', 'o', 'l', '1', 'I', '|']);
export const SIMILAR_SYMBOLS = new Set(['{', '}', '[', ']', '(', ')', '/', '\\', '\'', '"', '`', '~', ',', ';', ':', '.', '<', '>']);

/**
 * Generates an unbiased random integer in [min, max] using CSPRNG rejection sampling.
 * Eliminates modulo bias completely.
 */
export function getRandomInt(min, max) {
    if (min > max) throw new Error("min cannot be greater than max");
    const range = max - min + 1;
    if (range === 1) return min;

    const maxUint32 = 0xFFFFFFFF;
    const maxAcceptable = maxUint32 - (maxUint32 % range);
    const buffer = new Uint32Array(1);

    let randomVal;
    do {
        window.crypto.getRandomValues(buffer);
        randomVal = buffer[0];
    } while (randomVal >= maxAcceptable);

    return min + (randomVal % range);
}

/**
 * Returns random bytes array of length n.
 */
export function getRandomBytes(n) {
    const arr = new Uint8Array(n);
    window.crypto.getRandomValues(arr);
    return arr;
}

/**
 * Fisher-Yates in-place shuffle using CSPRNG.
 */
export function shuffleArray(array) {
    for (let i = array.length - 1; i > 0; i--) {
        const j = getRandomInt(0, i);
        [array[i], array[j]] = [array[j], array[i]];
    }
    return array;
}

/**
 * 1. Random Password Generator (CSPRNG)
 */
export function generateRandomPassword({
    length = 16,
    uppercase = true,
    lowercase = true,
    numbers = true,
    symbols = true,
    excludeAmbiguous = false,
    avoidSimilarSymbols = false
}) {
    let pool = '';
    const guaranteed = [];

    const filterChars = (chars) => {
        let result = '';
        for (const char of chars) {
            if (excludeAmbiguous && AMBIGUOUS_CHARS.has(char)) continue;
            if (avoidSimilarSymbols && SIMILAR_SYMBOLS.has(char)) continue;
            result += char;
        }
        return result;
    };

    const sets = [];
    if (uppercase) sets.push(filterChars(CHARSETS.uppercase));
    if (lowercase) sets.push(filterChars(CHARSETS.lowercase));
    if (numbers) sets.push(filterChars(CHARSETS.numbers));
    if (symbols) sets.push(filterChars(CHARSETS.symbols));

    if (sets.length === 0 || sets.every(s => s.length === 0)) {
        throw new Error("Seleziona almeno un set di caratteri valido");
    }

    // Ensure at least one character from each selected class
    for (const charSet of sets) {
        if (charSet.length > 0) {
            const idx = getRandomInt(0, charSet.length - 1);
            guaranteed.push(charSet[idx]);
            pool += charSet;
        }
    }

    const chars = [...guaranteed];
    for (let i = chars.length; i < length; i++) {
        const idx = getRandomInt(0, pool.length - 1);
        chars.push(pool[idx]);
    }

    // Cryptographic shuffle so guaranteed chars aren't predictably placed
    shuffleArray(chars);
    return chars.slice(0, length).join('');
}

/**
 * 2. Passphrase / Diceware Generator
 */
export function generatePassphrase({
    wordCount = 4,
    language = 'it',
    separator = '-',
    capitalization = 'title',
    includeNumber = false,
    includeSymbol = false
}) {
    const list = language === 'it' ? WORDLIST_IT : WORDLIST_EN;
    const selectedWords = [];

    for (let i = 0; i < wordCount; i++) {
        const idx = getRandomInt(0, list.length - 1);
        let word = list[idx];

        if (capitalization === 'title') {
            word = word.charAt(0).toUpperCase() + word.slice(1).toLowerCase();
        } else if (capitalization === 'upper') {
            word = word.toUpperCase();
        } else if (capitalization === 'lower') {
            word = word.toLowerCase();
        }
        selectedWords.push(word);
    }

    let sepChar = separator;
    if (separator === 'random-num') {
        sepChar = getRandomInt(0, 9).toString();
    } else if (separator === 'random-sym') {
        const syms = '!@#$%^&*_-+=';
        sepChar = syms[getRandomInt(0, syms.length - 1)];
    }

    let phrase = selectedWords.join(sepChar);

    if (includeNumber) {
        const num = getRandomInt(10, 99);
        phrase += `${sepChar}${num}`;
    }

    if (includeSymbol) {
        const symList = ['!', '?', '#', '$', '%', '*', '+'];
        const sym = symList[getRandomInt(0, symList.length - 1)];
        phrase += sym;
    }

    return phrase;
}

/**
 * 3. Secure Numeric PIN
 */
export function generatePIN(length = 6, avoidConsecutive = true, avoidRepeated = true) {
    let pin = '';
    let attempts = 0;

    while (attempts < 100) {
        attempts++;
        const digits = [];
        for (let i = 0; i < length; i++) {
            digits.push(getRandomInt(0, 9));
        }

        if (avoidRepeated) {
            // Check if all digits are the same, e.g. 111111
            const allSame = digits.every(d => d === digits[0]);
            if (allSame) continue;
        }

        if (avoidConsecutive) {
            // Check ascending or descending sequence
            let isAscending = true;
            let isDescending = true;
            for (let i = 1; i < digits.length; i++) {
                if (digits[i] !== (digits[i - 1] + 1) % 10) isAscending = false;
                if (digits[i] !== (digits[i - 1] - 1 + 10) % 10) isDescending = false;
            }
            if (isAscending || isDescending) continue;
        }

        pin = digits.join('');
        break;
    }

    if (!pin) {
        pin = Array.from({ length }, () => getRandomInt(0, 9)).join('');
    }

    return pin;
}

/**
 * 4. Entropy & Brute Force Analysis
 */
export function analyzeEntropy(password, mode = 'random') {
    if (!password) {
        return {
            entropyBits: 0,
            poolSize: 0,
            strengthLabel: 'Nessuna',
            strengthScore: 0,
            crackTimeOnline: 'Istantaneo',
            crackTimeOffline: 'Istantaneo',
            crackTimeSupercomputer: 'Istantaneo'
        };
    }

    let poolSize = 0;
    const len = password.length;

    if (mode === 'pin') {
        poolSize = 10;
    } else if (mode === 'passphrase') {
        // Diceware entropy: ~12.92 bits per word
        const words = password.split(/[-_.\s0-9!@#$%^&*+=]+/i).filter(Boolean);
        const wordBits = words.length * 12.92;
        const extraBits = (password.length - words.join('').length) * 3;
        const totalEntropy = Math.round(wordBits + extraBits);
        return formatEntropyResults(totalEntropy, password.length);
    } else {
        // Random mode character set analysis
        let hasLower = false;
        let hasUpper = false;
        let hasNumber = false;
        let hasSymbol = false;

        for (const char of password) {
            if (/[a-z]/.test(char)) hasLower = true;
            else if (/[A-Z]/.test(char)) hasUpper = true;
            else if (/[0-9]/.test(char)) hasNumber = true;
            else hasSymbol = true;
        }

        if (hasLower) poolSize += 26;
        if (hasUpper) poolSize += 26;
        if (hasNumber) poolSize += 10;
        if (hasSymbol) poolSize += 33;

        if (poolSize === 0) poolSize = 10;
    }

    const entropyBits = Math.round(len * Math.log2(poolSize));
    return formatEntropyResults(entropyBits, len);
}

function formatEntropyResults(entropyBits, length) {
    let strengthScore = 0;
    let strengthLabel = 'Molto debole';

    if (entropyBits >= 128) {
        strengthScore = 4;
        strengthLabel = 'Molto forte';
    } else if (entropyBits >= 80) {
        strengthScore = 4;
        strengthLabel = 'Molto forte';
    } else if (entropyBits >= 60) {
        strengthScore = 3;
        strengthLabel = 'Forte';
    } else if (entropyBits >= 40) {
        strengthScore = 2;
        strengthLabel = 'Moderata';
    } else if (entropyBits >= 28) {
        strengthScore = 1;
        strengthLabel = 'Debole';
    } else {
        strengthScore = 0;
        strengthLabel = 'Molto debole';
    }

    const combinations = Math.pow(2, Math.min(entropyBits, 150));

    const crackTimeOnline = formatTimeDuration(combinations / (100 * 2));
    const crackTimeOffline = formatTimeDuration(combinations / (100_000_000_000 * 2));
    const crackTimeSupercomputer = formatTimeDuration(combinations / (10_000_000_000_000 * 2));

    return {
        entropyBits,
        strengthScore,
        strengthLabel,
        crackTimeOnline,
        crackTimeOffline,
        crackTimeSupercomputer
    };
}

function formatTimeDuration(seconds) {
    if (!isFinite(seconds) || seconds > 1e18) return 'Oltre 1000 miliardi di anni';
    if (seconds < 0.001) return "< 1 millisecondo";
    if (seconds < 1) return "< 1 secondo";
    if (seconds < 60) return `${Math.round(seconds)} secondi`;
    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} minuti`;
    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} ore`;
    const days = hours / 24;
    if (days < 30) return `${Math.round(days)} giorni`;
    const months = days / 30.4;
    if (months < 12) return `${Math.round(months)} mesi`;
    const years = days / 365.25;
    if (years < 1000) return `${Math.round(years)} anni`;
    if (years < 1_000_000) return `${Math.round(years / 1000)} mila anni`;
    if (years < 1_000_000_000) return `${Math.round(years / 1_000_000)} milioni di anni`;
    return `${Math.round(years / 1_000_000_000)} miliardi di anni`;
}
