(function (root) {
  "use strict";

  const OFF = Object.freeze({
    RAW: 0,
    CT: 40_960,
    T1: 106_496,
    T2: 139_264,
    KEY: 237_568,
    META: 14_100_000,
    SCRATCH: 14_200_000,
    IDX_EN: 11_900_000,
    IDX_RU: 13_000_000
  });
  const ALPHABETS = Object.freeze([
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"
  ]);
  const LANGUAGES = Object.freeze(["Английский", "Русский"]);

  class WasmCipherEngine {
    constructor(instance) {
      this.exports = instance.exports;
      this.memory = this.exports.memory;
      this.base = this.exports.arena_ptr();
      this.exports.engine_init();
      this.exports.tok_reset(0);
    }

    static async fromBase64(encoded) {
      const binary = Uint8Array.from(atob(encoded.replace(/\s/g, "")), c => c.charCodeAt(0));
      const { instance } = await WebAssembly.instantiate(binary, {});
      return new WasmCipherEngine(instance);
    }

    bytes(offset, length) {
      return new Uint8Array(this.memory.buffer, this.base + offset, length);
    }

    dataView() {
      return new DataView(this.memory.buffer);
    }

    writeBytes(offset, bytes) {
      this.bytes(offset, bytes.length).set(bytes);
    }

    readBytes(offset, length) {
      return this.bytes(offset, length).slice();
    }

    writeRawText(text) {
      const value = String(text);
      if (value.length > 20_000) {
        throw new Error("Текст превышает лимит 20 000 символов.");
      }
      const view = this.dataView();
      for (let i = 0; i < value.length; i++) {
        view.setUint16(this.base + OFF.RAW + i * 2, value.charCodeAt(i), true);
      }
      return value.length;
    }

    normalize(text, lang) {
      const length = this.writeRawText(text);
      const count = this.exports.normL(length, lang);
      return this.readBytes(OFF.CT, count);
    }

    rebuildProfiles(corpora) {
      const encoder = new TextEncoder();
      const encoded = [];
      for (const [lang, text] of Object.entries(corpora)) {
        if (!text) continue;
        const bytes = encoder.encode(text);
        if (bytes.length > 450_000) {
          throw new Error(`${LANGUAGES[Number(lang)]}: корпус больше 450 КБ.`);
        }
        encoded.push([Number(lang), bytes]);
      }

      this.profiles = {};
      this.exports.engine_init();
      this.exports.net_reset();
      this.exports.tok_reset(0);
      const profiles = {};
      for (const [lang, bytes] of encoded) {
        this.writeBytes(OFF.RAW, bytes);
        const letters = this.exports.load_corpus(lang, OFF.RAW, bytes.length);
        if (letters < 4) {
          throw new Error(`${LANGUAGES[lang]}: в корпусе недостаточно букв.`);
        }
        profiles[lang] = {
          letters,
          words: this.exports.lex_count(lang),
          sourceOffset: lang === 0 ? OFF.IDX_EN : OFF.IDX_RU
        };
      }
      if (encoded.length) this.exports.train();
      this.profiles = profiles;
      return profiles;
    }

    getAlphabet(lang) {
      return ALPHABETS[lang];
    }

    formatText(original, values, lang) {
      const alphabet = ALPHABETS[lang];
      const index = new Map(Array.from(alphabet, (char, i) => [char, i]));
      let cursor = 0;
      let result = "";
      for (const char of String(original)) {
        const upper = char.toUpperCase() === "Ё" && lang === 1 ? "Е" : char.toUpperCase();
        const at = index.get(upper);
        if (at === undefined || cursor >= values.length) {
          result += char;
          continue;
        }
        const decoded = alphabet[values[cursor++]] || "";
        result += char === char.toLowerCase() ? decoded.toLowerCase() : decoded;
      }
      return result;
    }

    writeAlphabetIndices(values, offset) {
      this.writeBytes(offset, values);
    }

    writeU32(values, offset) {
      const view = this.dataView();
      for (let i = 0; i < values.length; i++) {
        view.setUint32(this.base + offset + i * 4, values[i], true);
      }
    }

    readF64(offset) {
      return this.dataView().getFloat64(this.base + offset, true);
    }

    readCString(offset, maxLength) {
      const bytes = this.bytes(offset, maxLength);
      let end = bytes.indexOf(0);
      if (end < 0) end = bytes.length;
      return new TextDecoder().decode(bytes.subarray(0, end));
    }
  }

  WasmCipherEngine.OFF = OFF;
  WasmCipherEngine.ALPHABETS = ALPHABETS;
  WasmCipherEngine.LANGUAGES = LANGUAGES;
  root.WasmCipherEngine = WasmCipherEngine;
})(globalThis);
