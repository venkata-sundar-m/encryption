// CryptUtil.js
// Interoperable AES-GCM encryption/decryption using PBKDF2-HMAC-SHA256.
// Format: base64(iv)::base64(salt)::base64(ciphertext+tag)

const CryptUtil = (() => {
  const ITERATIONS = 100_000;
  const KEY_LENGTH = 256; // bits
  const IV_LENGTH = 12;   // bytes
  const SALT_LENGTH = 16; // bytes

  // --- Helpers ---

  function getRandomBytes(len) {
    const bytes = new Uint8Array(len);
    crypto.getRandomValues(bytes);
    return bytes;
  }

  function toBase64(bytes) {
    // Convert Uint8Array/ArrayBuffer to base64
    const bin = String.fromCharCode(...new Uint8Array(bytes));
    return btoa(bin);
  }

  function fromBase64(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) 
        bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  async function deriveKey(passphrase, saltBytes) {
    const enc = new TextEncoder();
    const passBytes = enc.encode(passphrase);
    const baseKey = await crypto.subtle.importKey(
      "raw",
      passBytes,
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: ITERATIONS,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: KEY_LENGTH },
      false,
      ["encrypt", "decrypt"]
    );
  }

  // --- Public API ---

  async function encrypt(plaintext, passphrase) {
    const enc = new TextEncoder();
    const iv = getRandomBytes(IV_LENGTH);
    const salt = getRandomBytes(SALT_LENGTH);
    const key = await deriveKey(passphrase, salt);

    const ptBytes = enc.encode(plaintext);
    const ctBuffer = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      key,
      ptBytes
    );

    const ivB64 = toBase64(iv);
    const saltB64 = toBase64(salt);
    const ctB64 = toBase64(ctBuffer); // includes tag
    return `${ivB64}::${saltB64}::${ctB64}`;
  }

  async function decrypt(combined, passphrase) {
    const parts = combined.split("::");
    if (parts.length !== 3) {
      throw new Error("Invalid payload format. Expected IV::salt::ciphertext.");
    }
    const [ivB64, saltB64, ctB64] = parts;
    const iv = fromBase64(ivB64);
    const salt = fromBase64(saltB64);
    const ciphertext = fromBase64(ctB64);

    const key = await deriveKey(passphrase, salt);
    const ptBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      key,
      ciphertext
    );
    const dec = new TextDecoder();
    return dec.decode(ptBuffer);
  }

  function generatePassphrase(bytes = 32) {
    // Random passphrase, base64-encoded
    return toBase64(getRandomBytes(bytes));
  }

  return { encrypt, decrypt, generatePassphrase };
})();

 window.CryptUtil = CryptUtil;
