// Sıfırdan Saf JavaScript AES-256 (14 Tur) + PKCS#7 Dolgu + Manuel CBC Modülü

// Resmi NIST FIPS-197 Ek C.3 AES-256 Doğrulama Test Vektörü
export const NIST_AES256_VECTOR = {
  plaintextHex: "00112233445566778899aabbccddeeff",
  keyHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  expectedCiphertextHex: "8ea2b7ca516745bfeafc49904b496089"
};

// Standart 256 elemanlı AES S-Box tablosu (her baytın sabit yeni karşılığı)
const SBOX = new Uint8Array([
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]);

// Tur sabitleri (Rcon): Anahtar genişletmede her turda farklılık yaratır
const RCON = new Uint8Array([0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]);

// ==================== 1. ANAHTAR GENİŞLETME (KEY EXPANSION) ====================

// 32 baytlık ana anahtardan, 14 tur için toplam 15 adet 16 baytlık tur anahtarı üretir.
export function keyExpansion256(keyBytes) {
  if (keyBytes.length !== 32) {
    throw new Error("AES-256 anahtarı tam olarak 32 byte (256 bit) olmalıdır.");
  }

  // Toplam 15 tur anahtarı * 16 byte = 240 byte (60 adet 4 baytlık kelime)
  const expanded = new Uint8Array(240);
  expanded.set(keyBytes, 0);

  // İlk 8 kelime (32 byte) zaten ana anahtar; 8'den 59'a kadar kalan kelimeleri üret
  for (let word = 8; word < 60; word++) {
    // Bir önceki 4 baytlık kelimeyi kopyala
    const prevStart = (word - 1) * 4;
    const temp = [
      expanded[prevStart],
      expanded[prevStart + 1],
      expanded[prevStart + 2],
      expanded[prevStart + 3]
    ];

    if (word % 8 === 0) {
      // Adım A — RotWord: 4 baytı 1 adım sola kaydır
      const first = temp[0];
      temp[0] = temp[1];
      temp[1] = temp[2];
      temp[2] = temp[3];
      temp[3] = first;

      // Adım B — SubWord: 4 baytın her birini S-Box'tan geçir
      for (let i = 0; i < 4; i++) {
        temp[i] = SBOX[temp[i]];
      }

      // Adım C — Rcon: İlk baytı tur sabitiyle XOR yap
      temp[0] = temp[0] ^ RCON[word / 8];
    } else if (word % 8 === 4) {
      // AES-256'ya özel kural: Her 8 kelimenin ortasında sadece S-Box (SubWord) uygulanır
      for (let i = 0; i < 4; i++) {
        temp[i] = SBOX[temp[i]];
      }
    }

    // 8 kelime önceki değerle XOR yaparak yeni kelimeyi kaydet
    const oldStart = (word - 8) * 4;
    const currentStart = word * 4;
    for (let i = 0; i < 4; i++) {
      expanded[currentStart + i] = expanded[oldStart + i] ^ temp[i];
    }
  }

  // 240 baytı 15 ayrı 16 baytlık tur anahtarına böl
  const roundKeys = [];
  for (let r = 0; r < 15; r++) {
    roundKeys.push(expanded.slice(r * 16, (r + 1) * 16));
  }
  return roundKeys;
}

// ==================== 2. DÖRT TEMEL AES TUR İŞLEMİ ====================

// Adım 1 — AddRoundKey: Durum matrisini o turun 16 baytlık anahtarıyla XOR yapar.
function addRoundKey(state, roundKey) {
  for (let i = 0; i < 16; i++) {
    state[i] = state[i] ^ roundKey[i];
  }
}

// Adım 2 — SubBytes: Matristeki her baytı S-Box tablosundaki yeni değeriyle değiştirir.
function subBytes(state) {
  for (let i = 0; i < 16; i++) {
    state[i] = SBOX[state[i]];
  }
}

// Adım 3 — ShiftRows: Satırları sırasıyla 0, 1, 2 ve 3 adım sola kaydırır.
// 4x4 matrisin dizi indeks yerleşimi (sütun bazlı):
//   [ 0,  4,  8, 12 ]  -> 0. satır sabit
//   [ 1,  5,  9, 13 ]  -> 1. satır 1 adım sola
//   [ 2,  6, 10, 14 ]  -> 2. satır 2 adım sola
//   [ 3,  7, 11, 15 ]  -> 3. satır 3 adım sola
function shiftRows(state) {
  const copy = new Uint8Array(state);

  // 1. satır (1 adım sola)
  state[1]  = copy[5];
  state[5]  = copy[9];
  state[9]  = copy[13];
  state[13] = copy[1];

  // 2. satır (2 adım sola)
  state[2]  = copy[10];
  state[6]  = copy[14];
  state[10] = copy[2];
  state[14] = copy[6];

  // 3. satır (3 adım sola)
  state[3]  = copy[15];
  state[7]  = copy[3];
  state[11] = copy[7];
  state[15] = copy[11];
}

// GF(2^8) alanında 2 ile çarpma: 2 ile çarp, 1 baytı (255) taşarsa 256 çıkarıp 0x1b ile XOR yap.
function mul2(byte) {
  let doubled = byte * 2;
  if (doubled >= 256) {
    doubled = (doubled - 256) ^ 0x1b;
  }
  return doubled;
}

// GF(2^8) alanında 3 ile çarpma: (2 * x) XOR x
function mul3(byte) {
  return mul2(byte) ^ byte;
}

// Adım 4 — MixColumns: Her 4 baytlık dikey sütunu birbiriyle karıştırır (Yayılma / Çığ Etkisi).
function mixColumns(state) {
  for (let col = 0; col < 4; col++) {
    const i = col * 4;
    const s0 = state[i];
    const s1 = state[i + 1];
    const s2 = state[i + 2];
    const s3 = state[i + 3];

    state[i]     = mul2(s0) ^ mul3(s1) ^ s2       ^ s3;
    state[i + 1] = s0       ^ mul2(s1) ^ mul3(s2) ^ s3;
    state[i + 2] = s0       ^ s1       ^ mul2(s2) ^ mul3(s3);
    state[i + 3] = mul3(s0) ^ s1       ^ s2       ^ mul2(s3);
  }
}

// ==================== 3. 14 TURLU AES-256 ŞİFRELEME DÖNGÜSÜ ====================

// Tek bir 16 baytlık bloğu 14 tur şifreler ve ekranda göstermek için tüm 57 adımı kaydeder.
export function encryptBlockAES256WithTrace(blockBytes, keyBytes) {
  if (blockBytes.length !== 16) {
    throw new Error("AES blok boyutu tam olarak 16 byte (128 bit) olmalıdır.");
  }

  const roundKeys = keyExpansion256(keyBytes);
  const state = new Uint8Array(blockBytes);
  const trace = [];

  // O anki 4x4 matris durumunun kopyasını adım listesine kaydeder
  function saveStep(title, desc) {
    trace.push({
      title: title,
      desc: desc,
      state: new Uint8Array(state)
    });
  }

  saveStep(
    "Başlangıç Durumu (Düz Metin Bloğu)",
    "16 baytlık giriş bloğu, AES standardına göre sütun bazlı olarak 4×4 durum matrisine yerleştirildi."
  );

  // TUR 0: İlk anahtar karıştırma
  addRoundKey(state, roundKeys[0]);
  saveStep(
    "Tur 0 — AddRoundKey",
    "Giriş matrisi, 32 baytlık anahtarın ilk 16 baytı (Tur 0 anahtarı) ile XOR işlemine sokuldu."
  );

  // TUR 1 .. TUR 13: Dört işlemin tamamı uygulanır
  for (let round = 1; round <= 13; round++) {
    subBytes(state);
    saveStep(
      `Tur ${round} — SubBytes (S-Box)`,
      "Matristeki her bayt 256 elemanlı sabit S-Box tablosundan geçirildi (Karışıklık / Confusion)."
    );

    shiftRows(state);
    saveStep(
      `Tur ${round} — ShiftRows`,
      "0. satır sabit tutuldu; 1., 2. ve 3. satırlar sırasıyla 1, 2 ve 3 adım sola kaydırıldı."
    );

    mixColumns(state);
    saveStep(
      `Tur ${round} — MixColumns`,
      "Her 4 baytlık sütun GF(2^8) alanında karıştırılarak tek bitlik değişim tüm sütuna yayıldı (Diffusion)."
    );

    addRoundKey(state, roundKeys[round]);
    saveStep(
      `Tur ${round} — AddRoundKey`,
      `Matris, KeyExpansion ile üretilen Tur ${round} anahtarı ile XOR işlemine sokuldu.`
    );
  }

  // TUR 14 (Son Tur): MixColumns yapılmaz!
  subBytes(state);
  saveStep("Tur 14 (Son Tur) — SubBytes", "Son turun S-Box dönüşümü uygulandı.");

  shiftRows(state);
  saveStep(
    "Tur 14 (Son Tur) — ShiftRows",
    "Son turun satır kaydırması uygulandı. AES standardı gereği son turda MixColumns adımı atlanır."
  );

  addRoundKey(state, roundKeys[14]);
  saveStep(
    "Tur 14 (Son Tur) — AddRoundKey (Şifreli Blok Hazır)",
    "Son tur anahtarı (Tur 14) ile XOR yapıldı. Ortaya çıkan 16 byte, AES-256 şifreli bloğudur."
  );

  return {
    ciphertext: new Uint8Array(state),
    trace: trace
  };
}

// İzleme kaydı tutmadan tek 16 baytlık bloğu doğrudan şifreler (Manuel CBC için).
export function encryptBlockAES256(blockBytes, keyBytes) {
  return encryptBlockAES256WithTrace(blockBytes, keyBytes).ciphertext;
}

// ==================== 4. PKCS#7 DOLGU VE MANUEL CBC ZİNCİRLEME ====================

// Veriyi 16 baytın katına tamamlar. Eksik byte sayısı kadar o sayının değerini sona ekler.
export function pkcs7Pad(bytes) {
  const padLen = 16 - (bytes.length % 16);
  const padded = new Uint8Array(bytes.length + padLen);
  padded.set(bytes, 0);

  for (let i = bytes.length; i < padded.length; i++) {
    padded[i] = padLen;
  }
  return padded;
}

// Manuel AES-256-CBC: Her bloğu önceki şifreli blokla (ilk blokta IV ile) XOR yapıp şifreler.
export function manualCbcEncryptAES256(plainBytes, keyBytes, ivBytes) {
  if (ivBytes.length !== 16) {
    throw new Error("CBC modu için IV tam olarak 16 byte olmalıdır.");
  }

  const padded = pkcs7Pad(plainBytes);
  const output = new Uint8Array(padded.length);
  let previousBlock = new Uint8Array(ivBytes);

  for (let offset = 0; offset < padded.length; offset += 16) {
    const xoredBlock = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      xoredBlock[i] = padded[offset + i] ^ previousBlock[i];
    }

    const encryptedBlock = encryptBlockAES256(xoredBlock, keyBytes);
    output.set(encryptedBlock, offset);
    previousBlock = encryptedBlock;
  }

  return output;
}