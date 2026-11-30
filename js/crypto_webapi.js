// Şifreleme Motoru (Web Crypto API): PBKDF2, AES-256-GCM, AES-256-CBC ve 1-Byte Saldırı
import { concatBytes } from "./hex_utils.js";

// ==================== SABİT BOYUTLAR ====================
export const SALT_LENGTH = 16;           // 16 byte rastgele Salt (tuz)
export const IV_GCM_LENGTH = 12;         // 12 byte IV (GCM standardı)
export const IV_CBC_LENGTH = 16;         // 16 byte IV (CBC blok boyutu)
export const AUTH_TAG_LENGTH = 16;       // 16 byte bütünlük mührü (GCM)
export const PBKDF2_ITERATIONS = 100000; // Parolayı 100 bin tur karıştırma

// ==================== KÜÇÜK DAHİLİ YARDIMCILAR ====================

// Güvenli rastgele byte üretir (Salt ve IV için)
function randomBytes(length) {
  return window.crypto.getRandomValues(new Uint8Array(length));
}

// Kullanıcının yazdığı metin parolayı PBKDF2'nin kabul ettiği ham anahtara çevirir
async function importPassword(password, usage) {
  const passwordBytes = new TextEncoder().encode(password);
  return window.crypto.subtle.importKey(
    "raw",
    passwordBytes,
    { name: "PBKDF2" },
    false,
    [usage]
  );
}

// PBKDF2 ayarlarını tek yerde toplar
function getPbkdf2Options(salt) {
  return {
    name: "PBKDF2",
    salt: salt,
    iterations: PBKDF2_ITERATIONS,
    hash: "SHA-256"
  };
}

// ==================== 1. ANAHTAR TÜRETME (PBKDF2) ====================

// Parola + Salt'tan tarayıcının kullanacağı 256-bit AES anahtarını (CryptoKey) üretir.
export async function deriveAesKey(password, salt, algorithmName = "AES-GCM") {
  const baseKey = await importPassword(password, "deriveKey");

  return window.crypto.subtle.deriveKey(
    getPbkdf2Options(salt),
    baseKey,
    { name: algorithmName, length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

// Parola + Salt'tan 3. sekmede (aes_manual.js) kullanılmak üzere 32 byte ham anahtar üretir.
export async function deriveRawAesKeyBytes(password, salt) {
  const baseKey = await importPassword(password, "deriveBits");
  const rawBits = await window.crypto.subtle.deriveBits(
    getPbkdf2Options(salt),
    baseKey,
    256
  );
  return new Uint8Array(rawBits);
}

// ==================== 2. AES-256-GCM (GİZLİLİK + BÜTÜNLÜK) ====================

// Paket düzeni: [16B Salt | 12B IV | Şifreli Veri + 16B Auth Tag]
export async function encryptFileGCM(plainBytes, password) {
  // Adım 1: Her şifrelemede yeni Salt ve IV üret
  const salt = randomBytes(SALT_LENGTH);
  const iv = randomBytes(IV_GCM_LENGTH);

  // Adım 2: 256-bit AES-GCM anahtarını türet
  const key = await deriveAesKey(password, salt, "AES-GCM");

  // Adım 3: Şifrele (Web Crypto API, 16 byte Auth Tag'i sona otomatik ekler)
  const encryptedBuffer = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv },
    key,
    plainBytes
  );
  const ciphertextWithTag = new Uint8Array(encryptedBuffer);

  // Adım 4: Salt + IV + Şifreli Veri ve Tag'i tek pakette birleştir
  const packedBytes = concatBytes(salt, iv, ciphertextWithTag);

  return {
    packedBytes,
    salt,
    iv,
    ciphertextLength: ciphertextWithTag.length - AUTH_TAG_LENGTH,
    tagLength: AUTH_TAG_LENGTH
  };
}

// .enc paketini çözer ve 16 byte Auth Tag ile bütünlüğü doğrular.
export async function decryptFileGCM(packedBytes, password) {
  const minLength = SALT_LENGTH + IV_GCM_LENGTH + AUTH_TAG_LENGTH;
  if (packedBytes.length < minLength) {
    throw new Error("Geçersiz dosya: Bu dosya geçerli bir .enc paketi değil (boyut çok küçük).");
  }

  // Adım 1: Paketi parçalarına ayır
  const salt = packedBytes.slice(0, SALT_LENGTH);
  const iv = packedBytes.slice(SALT_LENGTH, SALT_LENGTH + IV_GCM_LENGTH);
  const ciphertextWithTag = packedBytes.slice(SALT_LENGTH + IV_GCM_LENGTH);

  // Adım 2: Aynı parola ve paketten çıkan Salt ile anahtarı yeniden türet
  const key = await deriveAesKey(password, salt, "AES-GCM");

  // Adım 3: Çöz ve bütünlüğü doğrula (Tag uyuşmazsa hata fırlatır)
  try {
    const decryptedBuffer = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv },
      key,
      ciphertextWithTag
    );
    return new Uint8Array(decryptedBuffer);
  } catch (err) {
    throw new Error(
      "DOĞRULAMA BAŞARISIZ! Parola yanlış veya dosya yolda/diskte değiştirilmiş (Auth Tag uyuşmadı)."
    );
  }
}

// ==================== 3. AES-256-CBC (SADECE GİZLİLİK) ====================

// Paket düzeni: [16B Salt | 16B IV | Şifreli Veri] (Auth Tag YOK)
export async function encryptFileCBC(plainBytes, password) {
  const salt = randomBytes(SALT_LENGTH);
  const iv = randomBytes(IV_CBC_LENGTH);
  const key = await deriveAesKey(password, salt, "AES-CBC");

  const encryptedBuffer = await window.crypto.subtle.encrypt(
    { name: "AES-CBC", iv: iv },
    key,
    plainBytes
  );
  const ciphertext = new Uint8Array(encryptedBuffer);
  const packedBytes = concatBytes(salt, iv, ciphertext);

  return {
    packedBytes,
    salt,
    iv,
    ciphertextLength: ciphertext.length
  };
}

// CBC paketini çözer. Bütünlük mührü olmadığı için müdahale varsa sessizce bozuk veri döner.
export async function decryptFileCBC(packedBytes, password) {
  const minLength = SALT_LENGTH + IV_CBC_LENGTH + 16;
  if (packedBytes.length < minLength) {
    throw new Error("Geçersiz CBC paketi (boyut çok küçük).");
  }

  const salt = packedBytes.slice(0, SALT_LENGTH);
  const iv = packedBytes.slice(SALT_LENGTH, SALT_LENGTH + IV_CBC_LENGTH);
  const ciphertext = packedBytes.slice(SALT_LENGTH + IV_CBC_LENGTH);

  const key = await deriveAesKey(password, salt, "AES-CBC");

  const decryptedBuffer = await window.crypto.subtle.decrypt(
    { name: "AES-CBC", iv: iv },
    key,
    ciphertext
  );
  return new Uint8Array(decryptedBuffer);
}

// ==================== 4. 1-BYTE MÜDAHALE (SALDIRI SİMÜLASYONU) ====================

// Şifreli paketin içindeki tek bir baytın sadece 1 bitini değiştirir (XOR 0x01).
export function tamperPacketByte(packedBytes, headerLength) {
  // Orijinal veriyi korumak için kopyasını al
  const modifiedBytes = new Uint8Array(packedBytes);
  const payloadLength = modifiedBytes.length - headerLength;

  // En az 2 blok varsa 1. şifreli bloğun 4. baytını boz (son bloktaki CBC dolgusuna dokunma).
  // Metin çok kısaysa IV'nin ilk baytını boz.
  let targetIndex;
  let region;

  if (payloadLength >= 32) {
    targetIndex = headerLength + 4;
    region = "Şifreli Veri (1. Blok)";
  } else {
    targetIndex = SALT_LENGTH;
    region = "IV (Başlangıç Vektörü)";
  }

  // Seçilen baytın son bitini tersine çevir
  const oldByte = modifiedBytes[targetIndex];
  const newByte = oldByte ^ 0x01;
  modifiedBytes[targetIndex] = newByte;

  return {
    modifiedBytes,
    targetIndex,
    oldHex: oldByte.toString(16).padStart(2, "0").toUpperCase(),
    newHex: newByte.toString(16).padStart(2, "0").toUpperCase(),
    region
  };
}