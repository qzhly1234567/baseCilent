// aes-crypto.js

/**
 * AES-GCM 加密（推荐模式，提供认证）
 * @param {string} plaintext - 要加密的明文
 * @param {string} password - 加密密码（建议16位以上）
 * @returns {Promise<string>} 返回 Base64 格式的加密字符串
 */
async function aesEncrypt(plaintext, password) {
  try {
    // 1. 生成随机 salt 和 IV
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12)); // GCM 推荐12字节IV

    // 2. 从密码派生密钥（使用 PBKDF2 增强安全性）
    const encoder = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits", "deriveKey"],
    );

    const key = await window.crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: salt,
        iterations: 100000, // 迭代次数越高越安全，但越慢
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );

    // 3. 加密数据
    const encrypted = await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv },
      key,
      encoder.encode(plaintext),
    );

    // 4. 组合 salt + iv + ciphertext（用于解密）
    const combined = new Uint8Array(
      salt.byteLength + iv.byteLength + encrypted.byteLength,
    );
    combined.set(salt, 0);
    combined.set(iv, salt.byteLength);
    combined.set(new Uint8Array(encrypted), salt.byteLength + iv.byteLength);

    // 5. 返回 Base64 字符串
    return btoa(String.fromCharCode(...combined));
  } catch (error) {
    throw new Error(`AES 加密失败: ${error.message}`);
  }
}

/**
 * AES-GCM 解密
 * @param {string} encryptedBase64 - Base64 格式的加密字符串
 * @param {string} password - 解密密码（必须与加密时相同）
 * @returns {Promise<string>} 返回解密后的明文
 */
async function aesDecrypt(encryptedBase64, password) {
  try {
    // 1. 解码 Base64
    const combined = Uint8Array.from(atob(encryptedBase64), c => c.charCodeAt(0));

    // 2. 分离 salt、iv 和密文
    const salt = combined.slice(0, 16);
    const iv = combined.slice(16, 28);
    const ciphertext = combined.slice(28);

    // 3. 重新派生密钥（必须与加密时参数完全一致）
    const encoder = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits", "deriveKey"],
    );

    const key = await window.crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: salt,
        iterations: 100000,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );

    // 4. 解密数据
    const decrypted = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv },
      key,
      ciphertext,
    );

    // 5. 返回明文
    return new TextDecoder().decode(decrypted);
  } catch (error) {
    throw new Error(`AES 解密失败（可能是密码错误）: ${error.message}`);
  }
}

// // ============= 使用示例 =============
// (async () => {
//   try {
//     const password = 'my-very-strong-password-12345';
//     const originalText = '这是一个需要加密的敏感信息！';
//
//     // 加密
//     const encrypted = await aesEncrypt(originalText, password);
//     console.log('加密结果:', encrypted);
//     console.log('加密长度:', encrypted.length);
//
//     // 解密
//     const decrypted = await aesDecrypt(encrypted, password);
//     console.log('解密结果:', decrypted);
//     console.log('是否一致:', decrypted === originalText); // true
//
//   } catch (error) {
//     console.error('错误:', error.message);
//   }
// })();
