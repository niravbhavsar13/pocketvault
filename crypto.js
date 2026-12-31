/* PocketVault Cryptography & Password Utilities
 * Uses native Web Crypto API only (PBKDF2-SHA256 + AES-256-GCM).
 * Zero network calls, zero third-party libraries.
 */
(function (global) {
  'use strict';

  const FORMAT_VERSION = 1;
  const DEFAULT_ITERATIONS = 210000;
  const SALT_BYTES = 16;
  const IV_BYTES = 12;

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const CHARSETS = {
    lower: 'abcdefghijklmnopqrstuvwxyz',
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    digits: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.<>?'
  };

  const AMBIGUOUS = new Set(['0', 'O', 'o', '1', 'l', 'I', '|']);

  // Curated short, easy-to-type wordlist for memorable offline passphrases
  const WORDS = [
    'acorn', 'alder', 'amber', 'anchor', 'apple', 'apron', 'arch', 'arena', 'atlas', 'autumn',
    'badge', 'baker', 'bamboo', 'barn', 'basin', 'beach', 'beacon', 'berry', 'birch', 'blade',
    'bloom', 'board', 'boat', 'boulder', 'breeze', 'bridge', 'brook', 'brush', 'cabin', 'cactus',
    'cairn', 'camel', 'candle', 'canyon', 'canvas', 'cape', 'cargo', 'cedar', 'cellar', 'chalk',
    'charm', 'cherry', 'chime', 'cider', 'circle', 'cliff', 'clock', 'cloud', 'clover', 'coach',
    'coast', 'cobble', 'coconut', 'comet', 'compass', 'copper', 'coral', 'cottage', 'cotton', 'cove',
    'cradle', 'craft', 'crane', 'creek', 'crest', 'crown', 'crystal', 'cupid', 'curve', 'cycle',
    'daisy', 'dawn', 'delta', 'denim', 'desert', 'dial', 'dock', 'drift', 'drum', 'dune',
    'eagle', 'earth', 'echo', 'elm', 'ember', 'engine', 'epoch', 'fable', 'falcon', 'farm',
    'feather', 'fennel', 'fern', 'ferry', 'field', 'fig', 'finch', 'fjord', 'flame', 'flask',
    'flint', 'flora', 'flute', 'fog', 'forest', 'forge', 'fossil', 'fox', 'frame', 'frost',
    'gable', 'garden', 'garnet', 'gate', 'gazelle', 'gecko', 'gem', 'geyser', 'glade', 'glider',
    'globe', 'grain', 'granite', 'grape', 'grass', 'gravel', 'grove', 'guide', 'gull', 'harbor',
    'harvest', 'haven', 'hawk', 'hazel', 'hearth', 'hedge', 'helm', 'heron', 'hill', 'hollow',
    'honey', 'horizon', 'hound', 'icicle', 'index', 'indigo', 'inlet', 'iris', 'iron', 'island',
    'ivory', 'jacket', 'jade', 'jar', 'jasmine', 'jetty', 'jewel', 'juniper', 'kayak', 'kelp',
    'kettle', 'key', 'kite', 'knot', 'koala', 'ladder', 'lagoon', 'lake', 'lamp', 'larch',
    'lark', 'lantern', 'laurel', 'leaf', 'ledge', 'lemon', 'lens', 'light', 'lilac', 'linen',
    'lion', 'lizard', 'locket', 'lodge', 'lofty', 'lotus', 'lynx', 'magnet', 'maple', 'marble',
    'marigold', 'marsh', 'meadow', 'melon', 'mesa', 'mint', 'mirror', 'mist', 'moat', 'monarch',
    'moon', 'moss', 'moth', 'mount', 'mulch', 'nebula', 'nectar', 'needle', 'nest', 'nettle',
    'nickel', 'night', 'north', 'notch', 'novel', 'nutmeg', 'oak', 'oasis', 'ocean', 'olive',
    'onyx', 'opal', 'orbit', 'orchid', 'oriole', 'osprey', 'otter', 'owl', 'paddle', 'palm',
    'panda', 'panel', 'paper', 'park', 'parlor', 'path', 'peach', 'peak', 'pearl', 'pebble',
    'pelican', 'pencil', 'pepper', 'perch', 'petal', 'pier', 'pine', 'piper', 'pivot', 'planet',
    'plaza', 'plover', 'plum', 'pocket', 'pond', 'poplar', 'porch', 'portal', 'prairie', 'prism',
    'quartz', 'quill', 'quince', 'rabbit', 'radar', 'radish', 'rain', 'ridge', 'ripple', 'river',
    'robin', 'rocket', 'roost', 'rowan', 'ruby', 'saddle', 'safari', 'saffron', 'sage', 'sail',
    'salmon', 'sand', 'sapling', 'satchel', 'scarf', 'scout', 'scroll', 'seal', 'seed', 'sequoia',
    'shadow', 'shell', 'shore', 'sierra', 'silk', 'silver', 'sketch', 'slate', 'sleet', 'slope',
    'smoke', 'snow', 'solar', 'sorrel', 'spark', 'sparrow', 'spice', 'spruce', 'star', 'stone',
    'storm', 'stream', 'stroll', 'summit', 'sun', 'swift', 'syrup', 'table', 'tango', 'teak',
    'temple', 'terra', 'thistle', 'thorn', 'thrush', 'tide', 'tiger', 'timber', 'toast', 'topaz',
    'torch', 'tower', 'trail', 'tree', 'trefoil', 'trench', 'troupe', 'trout', 'tulip', 'tundra',
    'tunnel', 'turtle', 'twig', 'umber', 'valley', 'valve', 'velvet', 'vessel', 'violet', 'vista',
    'voyage', 'waffle', 'walnut', 'water', 'wave', 'weasel', 'whale', 'wheat', 'wheel', 'willow',
    'wind', 'wing', 'winter', 'wisp', 'wolf', 'wood', 'wren', 'yarrow', 'yonder', 'zephyr'
  ];

  function getCrypto() {
    const c = global.crypto;
    if (!c || !c.subtle || !c.getRandomValues) {
      throw new Error('Secure Web Crypto API is unavailable in this browser context. Open PocketVault over HTTPS or localhost.');
    }
    return c;
  }

  function bytesToBase64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  // Unbiased random integer in [0, max) using rejection sampling
  function randomInt(max) {
    if (max <= 0 || max > 0xffffffff) throw new Error('Invalid random range');
    const c = getCrypto();
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    let val;
    do {
      c.getRandomValues(buf);
      val = buf[0];
    } while (val >= limit);
    return val % max;
  }

  function shuffleArray(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  async function deriveKey(password, saltBytes, iterations) {
    const subtle = getCrypto().subtle;
    const baseKey = await subtle.importKey(
      'raw',
      encoder.encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: iterations,
        hash: 'SHA-256'
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptWithKey(key, saltB64, iterations, dataObj) {
    const c = getCrypto();
    const iv = c.getRandomValues(new Uint8Array(IV_BYTES));
    const plaintext = encoder.encode(JSON.stringify(dataObj));
    const ciphertext = await c.subtle.encrypt(
      { name: 'AES-GCM', iv: iv },
      key,
      plaintext
    );
    return {
      app: 'PocketVault',
      version: FORMAT_VERSION,
      kdf: 'PBKDF2-SHA256',
      cipher: 'AES-256-GCM',
      iterations: iterations,
      salt: saltB64,
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
      updatedAt: new Date().toISOString()
    };
  }

  async function createVault(masterPassword, dataObj) {
    const c = getCrypto();
    const salt = c.getRandomValues(new Uint8Array(SALT_BYTES));
    const saltB64 = bytesToBase64(salt);
    const key = await deriveKey(masterPassword, salt, DEFAULT_ITERATIONS);
    const blob = await encryptWithKey(key, saltB64, DEFAULT_ITERATIONS, dataObj);
    return {
      key: key,
      saltB64: saltB64,
      iterations: DEFAULT_ITERATIONS,
      blob: blob
    };
  }

  async function unlockVault(masterPassword, blob) {
    if (!validateVaultBlob(blob)) {
      throw new Error('Invalid or corrupted vault file.');
    }
    const salt = base64ToBytes(blob.salt);
    const iv = base64ToBytes(blob.iv);
    const ciphertext = base64ToBytes(blob.ciphertext);
    const key = await deriveKey(masterPassword, salt, blob.iterations);
    let decrypted;
    try {
      decrypted = await getCrypto().subtle.decrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        ciphertext
      );
    } catch (_err) {
      const authErr = new Error('Incorrect master password.');
      authErr.code = 'BAD_PASSWORD';
      throw authErr;
    }
    const data = JSON.parse(decoder.decode(decrypted));
    return {
      key: key,
      saltB64: blob.salt,
      iterations: blob.iterations,
      data: data
    };
  }

  function validateVaultBlob(obj) {
    return Boolean(
      obj &&
      typeof obj === 'object' &&
      obj.cipher === 'AES-256-GCM' &&
      typeof obj.salt === 'string' &&
      typeof obj.iv === 'string' &&
      typeof obj.ciphertext === 'string' &&
      typeof obj.iterations === 'number' &&
      obj.iterations >= 100000 &&
      obj.iterations <= 2000000
    );
  }

  function filterAmbiguous(chars, avoid) {
    if (!avoid) return chars;
    return Array.from(chars).filter((ch) => !AMBIGUOUS.has(ch)).join('');
  }

  function generatePassword(opts) {
    const options = Object.assign({
      length: 20,
      upper: true,
      lower: true,
      digits: true,
      symbols: true,
      avoidAmbiguous: false
    }, opts || {});

    const length = Math.max(8, Math.min(64, Number(options.length) || 20));
    const pools = [];
    if (options.lower) pools.push(filterAmbiguous(CHARSETS.lower, options.avoidAmbiguous));
    if (options.upper) pools.push(filterAmbiguous(CHARSETS.upper, options.avoidAmbiguous));
    if (options.digits) pools.push(filterAmbiguous(CHARSETS.digits, options.avoidAmbiguous));
    if (options.symbols) pools.push(filterAmbiguous(CHARSETS.symbols, options.avoidAmbiguous));

    if (pools.length === 0) {
      pools.push(filterAmbiguous(CHARSETS.lower, options.avoidAmbiguous));
    }

    const combined = pools.join('');
    const result = [];

    // Ensure at least one character from each selected category
    for (let i = 0; i < pools.length && result.length < length; i++) {
      const pool = pools[i];
      result.push(pool[randomInt(pool.length)]);
    }

    while (result.length < length) {
      result.push(combined[randomInt(combined.length)]);
    }

    return shuffleArray(result).join('');
  }

  function generatePassphrase(opts) {
    const options = Object.assign({
      words: 4,
      separator: '-',
      capitalize: true,
      includeNumber: true
    }, opts || {});

    const count = Math.max(3, Math.min(8, Number(options.words) || 4));
    const chosen = [];
    for (let i = 0; i < count; i++) {
      let w = WORDS[randomInt(WORDS.length)];
      if (options.capitalize) {
        w = w.charAt(0).toUpperCase() + w.slice(1);
      }
      chosen.push(w);
    }
    if (options.includeNumber) {
      const num = String(randomInt(90) + 10);
      const pos = randomInt(chosen.length);
      chosen[pos] = chosen[pos] + num;
    }
    return chosen.join(options.separator);
  }

  function estimateCrackTime(bits) {
    // Assumes 10^10 offline guesses/sec (modern GPU cluster without KDF slowdown)
    const guesses = Math.pow(2, bits - 1);
    const seconds = guesses / 1e10;
    if (seconds < 1) return 'Instant';
    if (seconds < 60) return Math.round(seconds) + ' seconds';
    if (seconds < 3600) return Math.round(seconds / 60) + ' minutes';
    if (seconds < 86400) return Math.round(seconds / 3600) + ' hours';
    if (seconds < 2629800) return Math.round(seconds / 86400) + ' days';
    if (seconds < 31557600) return Math.round(seconds / 2629800) + ' months';
    const years = seconds / 31557600;
    if (years < 1000) return Math.round(years) + ' years';
    if (years < 1e6) return Math.round(years / 1000) + 'k years';
    if (years < 1e9) return Math.round(years / 1e6) + 'M years';
    return 'Centuries+';
  }

  function evaluateStrength(pw) {
    if (!pw || typeof pw !== 'string') {
      return { bits: 0, score: 0, label: 'Empty', level: 'weak', crackTime: 'Instant' };
    }
    let poolSize = 0;
    if (/[a-z]/.test(pw)) poolSize += 26;
    if (/[A-Z]/.test(pw)) poolSize += 26;
    if (/[0-9]/.test(pw)) poolSize += 10;
    if (/[^a-zA-Z0-9\s]/.test(pw)) poolSize += 33;
    if (/\s/.test(pw)) poolSize += 1;

    // Account slightly for repeated characters & simple sequential patterns
    const uniqueRatio = new Set(pw).size / pw.length;
    let rawBits = pw.length * Math.log2(Math.max(poolSize, 1));

    // Check if looks like a multi-word passphrase
    const words = pw.trim().split(/[\s\-_.,]+/).filter(Boolean);
    if (words.length >= 3 && words.every((w) => w.length >= 3)) {
      rawBits = Math.max(rawBits * 0.85, words.length * Math.log2(WORDS.length) + (/[0-9]/.test(pw) ? 6 : 0));
    }

    let bits = rawBits * (0.55 + 0.45 * uniqueRatio);
    if (/^(1234|password|qwerty|abc123|letmein|admin)/i.test(pw)) {
      bits = Math.min(bits, 24);
    }
    bits = Math.max(0, Math.round(bits));

    let score = 1;
    let label = 'Weak';
    let level = 'weak';
    if (bits >= 85 && pw.length >= 14) {
      score = 4;
      label = 'Strong';
      level = 'strong';
    } else if (bits >= 60 && pw.length >= 10) {
      score = 3;
      label = 'Good';
      level = 'good';
    } else if (bits >= 40) {
      score = 2;
      label = 'Fair';
      level = 'fair';
    } else {
      score = 1;
      label = 'Weak';
      level = 'weak';
    }

    return {
      bits: bits,
      score: score,
      label: label,
      level: level,
      crackTime: estimateCrackTime(bits)
    };
  }

  function computeHealthAudit(entries) {
    const withPassword = entries.filter((e) => e.category !== 'Cards' && e.password && e.password.length > 0);
    const weak = [];
    const old = [];
    const freq = new Map();
    const now = Date.now();
    const yearMs = 365 * 24 * 60 * 60 * 1000;

    let strongCount = 0;

    for (const entry of withPassword) {
      const s = evaluateStrength(entry.password);
      if (s.score <= 2) {
        weak.push({ entry: entry, strength: s });
      } else if (s.score === 4) {
        strongCount++;
      }

      const key = entry.password;
      if (!freq.has(key)) freq.set(key, []);
      freq.get(key).push(entry);

      const ts = new Date(entry.updatedAt || entry.createdAt || now).getTime();
      if (!Number.isNaN(ts) && now - ts > yearMs) {
        old.push(entry);
      }
    }

    const reused = [];
    for (const group of freq.values()) {
      if (group.length > 1) {
        for (const e of group) reused.push(e);
      }
    }

    let score = 100;
    if (withPassword.length > 0) {
      const weakPenalty = (weak.length / withPassword.length) * 45;
      const reusePenalty = (reused.length / withPassword.length) * 40;
      const oldPenalty = (old.length / withPassword.length) * 15;
      score = Math.max(0, Math.round(100 - weakPenalty - reusePenalty - oldPenalty));
    }

    return {
      total: withPassword.length,
      strongCount: strongCount,
      weak: weak,
      reused: reused,
      old: old,
      score: score
    };
  }

  global.VaultCrypto = {
    FORMAT_VERSION: FORMAT_VERSION,
    DEFAULT_ITERATIONS: DEFAULT_ITERATIONS,
    createVault: createVault,
    unlockVault: unlockVault,
    encryptWithKey: encryptWithKey,
    validateVaultBlob: validateVaultBlob,
    generatePassword: generatePassword,
    generatePassphrase: generatePassphrase,
    evaluateStrength: evaluateStrength,
    computeHealthAudit: computeHealthAudit,
    WORDS_COUNT: WORDS.length
  };
})(window);
