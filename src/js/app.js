/**
 * Generatore di password: interfaccia.
 * Tutta la casualità viene da crypto-engine.js (Web Crypto, CSPRNG).
 * Gli stati visivi passano da attributi data-* e aria-*: lo stile vive in input.css.
 */

import {
    generateRandomPassword,
    generatePassphrase,
    generatePIN,
    analyzeEntropy
} from './crypto-engine.js';

const MODE_LABELS = { random: 'Casuale', passphrase: 'Passphrase', pin: 'PIN' };
const HISTORY_MAX = 8;
const METER_MAX_BITS = 128;

const TIPS = {
    weak: 'Si indovina in fretta: aumenta la lunghezza o aggiungi altri tipi di caratteri.',
    fair: 'Va bene per account poco importanti. Per email e banca allungala.',
    good: 'Buona per la maggior parte degli account.',
    strong: 'Resiste anche se il database del servizio viene rubato.'
};

const state = {
    mode: 'random',
    currentPassword: '',
    isMasked: false,
    serial: 0,
    history: [],
    randomConfig: {
        length: 16,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        excludeAmbiguous: false,
        avoidSimilarSymbols: false
    },
    passphraseConfig: {
        wordCount: 4,
        language: 'it',
        separator: '-',
        capitalization: 'title',
        includeNumber: true,
        includeSymbol: false
    },
    pinConfig: {
        length: 6,
        avoidConsecutive: true,
        avoidRepeated: true
    }
};

const $ = (id) => document.getElementById(id);
let el = {};

document.addEventListener('DOMContentLoaded', () => {
    el = {
        envelope: $('envelope'),
        password: $('password-display'),
        maskedLabel: $('masked-label'),
        serial: $('serial'),
        charCount: $('char-count'),
        copyBtn: $('btn-copy'),
        copyText: $('btn-copy-text'),
        regenBtn: $('btn-regenerate'),
        maskBtn: $('btn-toggle-mask'),
        strengthLabel: $('strength-label'),
        entropyBits: $('entropy-bits'),
        meter: $('meter'),
        meterFill: $('meter-fill'),
        tip: $('strength-tip'),
        crackOnline: $('crack-online'),
        crackOffline: $('crack-offline'),
        crackSuper: $('crack-super'),
        history: $('history-list'),
        emptyHistory: $('empty-history'),
        clearHistory: $('btn-clear-history')
    };

    setupEventListeners();
    setupKeyboardShortcuts();
    syncPresets();
    switchTab('random');
});

function setupEventListeners() {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
        btn.addEventListener('click', () => switchTab(btn.dataset.mode));
    });

    el.copyBtn.addEventListener('click', () => {
        copyToClipboard(state.currentPassword, el.copyBtn);
        addToHistory(state.currentPassword);
    });

    el.regenBtn.addEventListener('click', regenerateByHand);

    el.maskBtn.addEventListener('click', () => {
        state.isMasked = !state.isMasked;
        updateMask();
    });

    // Casuale
    bindRange('random-length-slider', 'random-length-val', state.randomConfig, 'length');
    bindPresets('.preset-len-btn', 'random-length-slider', 'random-length-val', state.randomConfig);
    bindCheckbox('chk-uppercase', state.randomConfig, 'uppercase');
    bindCheckbox('chk-lowercase', state.randomConfig, 'lowercase');
    bindCheckbox('chk-numbers', state.randomConfig, 'numbers');
    bindCheckbox('chk-symbols', state.randomConfig, 'symbols');
    bindCheckbox('chk-ambiguous', state.randomConfig, 'excludeAmbiguous');
    bindCheckbox('chk-similar', state.randomConfig, 'avoidSimilarSymbols');

    // Passphrase
    bindRange('passphrase-words-slider', 'passphrase-words-val', state.passphraseConfig, 'wordCount');
    bindSelect('passphrase-lang', state.passphraseConfig, 'language');
    bindSelect('passphrase-separator', state.passphraseConfig, 'separator');
    bindSelect('passphrase-capitalization', state.passphraseConfig, 'capitalization');
    bindCheckbox('chk-pass-number', state.passphraseConfig, 'includeNumber');
    bindCheckbox('chk-pass-symbol', state.passphraseConfig, 'includeSymbol');

    // PIN
    bindRange('pin-length-slider', 'pin-length-val', state.pinConfig, 'length');
    bindPresets('.preset-pin-btn', 'pin-length-slider', 'pin-length-val', state.pinConfig);
    bindCheckbox('chk-pin-consecutive', state.pinConfig, 'avoidConsecutive');
    bindCheckbox('chk-pin-repeated', state.pinConfig, 'avoidRepeated');

    el.clearHistory.addEventListener('click', () => {
        state.history = [];
        renderHistory();
    });
}

function bindRange(sliderId, valueId, config, prop) {
    const slider = $(sliderId);
    const value = $(valueId);
    slider.addEventListener('input', () => {
        config[prop] = parseInt(slider.value, 10);
        value.textContent = config[prop];
        syncPresets();
        generate();
    });
}

function bindPresets(selector, sliderId, valueId, config) {
    document.querySelectorAll(selector).forEach((btn) => {
        btn.addEventListener('click', () => {
            const len = parseInt(btn.dataset.len, 10);
            config.length = len;
            $(sliderId).value = len;
            $(valueId).textContent = len;
            syncPresets();
            generate();
        });
    });
}

function syncPresets() {
    document.querySelectorAll('.preset-len-btn').forEach((btn) => {
        btn.setAttribute('aria-pressed', String(parseInt(btn.dataset.len, 10) === state.randomConfig.length));
    });
    document.querySelectorAll('.preset-pin-btn').forEach((btn) => {
        btn.setAttribute('aria-pressed', String(parseInt(btn.dataset.len, 10) === state.pinConfig.length));
    });
}

function bindCheckbox(id, config, prop) {
    $(id).addEventListener('change', (e) => {
        config[prop] = e.target.checked;
        generate();
    });
}

function bindSelect(id, config, prop) {
    $(id).addEventListener('change', (e) => {
        config[prop] = e.target.value;
        generate();
    });
}

function setupKeyboardShortcuts() {
    window.addEventListener('keydown', (e) => {
        if (e.code !== 'Space') return;
        const tag = document.activeElement?.tagName;
        // Su pulsanti, campi e select lo Spazio mantiene il suo comportamento
        if (['INPUT', 'TEXTAREA', 'SELECT', 'BUTTON'].includes(tag)) return;
        e.preventDefault();
        regenerateByHand();
    });
}

function switchTab(mode) {
    state.mode = mode;
    document.querySelectorAll('.tab-btn').forEach((btn) => {
        btn.setAttribute('aria-selected', String(btn.dataset.mode === mode));
    });
    document.querySelectorAll('.mode-panel').forEach((panel) => {
        panel.hidden = panel.dataset.panel !== mode;
    });
    generate();
}

function regenerateByHand() {
    generate();
    addToHistory(state.currentPassword);
}

function generate() {
    try {
        let password;
        if (state.mode === 'passphrase') {
            password = generatePassphrase(state.passphraseConfig);
        } else if (state.mode === 'pin') {
            const { length, avoidConsecutive, avoidRepeated } = state.pinConfig;
            password = generatePIN(length, avoidConsecutive, avoidRepeated);
        } else {
            password = generateRandomPassword(state.randomConfig);
        }

        state.currentPassword = password;
        state.serial += 1;
        renderPassword(password);
        updateStrength(password);
    } catch (err) {
        console.error('Errore nella generazione:', err);
        state.currentPassword = '';
        const msg = document.createElement('span');
        msg.className = 'error';
        msg.textContent = err.message;
        el.password.replaceChildren(msg);
    }
}

function renderPassword(password) {
    const frag = document.createDocumentFragment();
    for (const char of password) {
        const span = document.createElement('span');
        if (/[0-9]/.test(char)) span.className = 'ch-digit';
        else if (!/[A-Za-z\s]/.test(char)) span.className = 'ch-symbol';
        span.textContent = char;
        frag.appendChild(span);
    }
    el.password.replaceChildren(frag);

    // Inchiostro fresco: una breve dissolvenza a ogni nuova stampa
    el.password.classList.remove('is-fresh');
    void el.password.offsetWidth;
    el.password.classList.add('is-fresh');

    el.serial.textContent = `Busta n. ${String(state.serial).padStart(4, '0')}`;
    el.charCount.textContent = password.length;
    el.maskedLabel.textContent = `${password.length} caratteri nascosti`;
    updateMask();
}

function updateMask() {
    el.envelope.dataset.masked = String(state.isMasked);
    el.password.setAttribute('aria-hidden', String(state.isMasked));
    el.maskBtn.setAttribute('aria-pressed', String(state.isMasked));
    const label = state.isMasked ? 'Mostra la password' : 'Nascondi la password';
    el.maskBtn.setAttribute('aria-label', label);
    el.maskBtn.title = label;
}

function strengthLevel(score) {
    if (score >= 4) return 'strong';
    if (score === 3) return 'good';
    if (score === 2) return 'fair';
    return 'weak';
}

function updateStrength(password) {
    const analysis = analyzeEntropy(password, state.mode);
    const level = strengthLevel(analysis.strengthScore);

    el.envelope.dataset.strength = level;
    el.strengthLabel.textContent = analysis.strengthLabel;
    el.entropyBits.textContent = analysis.entropyBits;
    el.tip.textContent = TIPS[level];

    const ratio = Math.min(analysis.entropyBits, METER_MAX_BITS) / METER_MAX_BITS;
    el.meterFill.style.transform = `scaleX(${Math.max(ratio, 0.02)})`;
    el.meter.setAttribute('aria-valuenow', String(Math.min(analysis.entropyBits, METER_MAX_BITS)));

    el.crackOnline.textContent = analysis.crackTimeOnline;
    el.crackOffline.textContent = analysis.crackTimeOffline;
    el.crackSuper.textContent = analysis.crackTimeSupercomputer;
}

function addToHistory(password) {
    if (!password) return;
    if (state.history[0]?.password === password) return;

    state.history.unshift({
        password,
        mode: state.mode,
        time: new Date().toLocaleTimeString('it-IT', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    });
    state.history.length = Math.min(state.history.length, HISTORY_MAX);
    renderHistory();
}

const COPY_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="13" height="13" x="9" y="9" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
const CHECK_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';

function renderHistory() {
    const empty = state.history.length === 0;
    el.emptyHistory.hidden = !empty;
    el.clearHistory.hidden = empty;

    el.history.replaceChildren(...state.history.map((item) => {
        const row = document.createElement('div');
        row.className = 'history-item';

        const mode = document.createElement('span');
        mode.className = 'mode';
        mode.textContent = MODE_LABELS[item.mode];

        const pw = document.createElement('span');
        pw.className = 'pw';
        pw.textContent = item.password;

        const time = document.createElement('span');
        time.className = 'time';
        time.textContent = item.time;

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'icon-btn';
        btn.title = 'Copia';
        btn.setAttribute('aria-label', `Copia la password delle ${item.time}`);
        btn.innerHTML = COPY_ICON;
        btn.addEventListener('click', () => copyToClipboard(item.password, btn));

        row.append(mode, pw, time, btn);
        return row;
    }));
}

async function copyToClipboard(text, btn) {
    if (!text) return;
    try {
        await navigator.clipboard.writeText(text);
    } catch {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
    }
    showCopied(btn);
}

function showCopied(btn) {
    if (btn === el.copyBtn) {
        el.copyText.textContent = 'Copiata';
        clearTimeout(btn._t);
        btn._t = setTimeout(() => { el.copyText.textContent = 'Copia'; }, 1500);
        return;
    }
    btn.innerHTML = CHECK_ICON;
    clearTimeout(btn._t);
    btn._t = setTimeout(() => { btn.innerHTML = COPY_ICON; }, 1500);
}
