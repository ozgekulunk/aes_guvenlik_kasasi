// Yardımcı Modül: Dosya Okuma, İndirme, Byte Birleştirme ve Hex Dönüşümleri

// Dahili yardımcı: Tek bir baytı (0-255) iki haneli Hex yazısına çevirir. Örnek: 10 -> "0A"
function byteToHex(byte) {
  return byte.toString(16).padStart(2, "0").toUpperCase();
}

// 1. Seçilen dosyayı bilgisayarın işlediği 0-255 arası byte dizisine (Uint8Array) çevirir.
export async function readFileAsBytes(file) {
  const arrayBuffer = await file.arrayBuffer();
  return new Uint8Array(arrayBuffer);
}

// 2. Elimizdeki byte dizisini kullanıcının bilgisayarına dosya olarak indirir.
export function downloadBytes(bytes, filename) {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);

  // İş bitince geçici tarayıcı bağlantısını bellekten siler
  URL.revokeObjectURL(url);
}

// 3. Birden fazla byte dizisini (örneğin Salt + IV + Şifreli Veri) uç uca birleştirir.
export function concatBytes(...arrays) {
  // Önce hepsinin toplam uzunluğunu bul
  let totalLength = 0;
  for (let i = 0; i < arrays.length; i++) {
    totalLength += arrays[i].length;
  }

  // Toplam boyutta yeni bir dizi aç ve parçaları sırayla yerleştir
  const result = new Uint8Array(totalLength);
  let position = 0;

  for (let i = 0; i < arrays.length; i++) {
    result.set(arrays[i], position);
    position += arrays[i].length;
  }

  return result;
}

// 4. Byte dizisinin ilk 'limit' kadar baytını ekranda göstermek için boşluklu Hex'e çevirir.
export function bytesToHex(bytes, limit = 64) {
  const count = Math.min(bytes.length, limit);
  const parts = [];

  for (let i = 0; i < count; i++) {
    parts.push(byteToHex(bytes[i]));
  }

  let text = parts.join(" ");
  if (bytes.length > limit) {
    text += ` ... (+${bytes.length - limit} byte)`;
  }
  return text;
}

// 5. Byte dizisini Hex'e çevirir; bozulan tek baytı (tamperedIndex) kırmızı etiketle işaretler.
export function bytesToHexHighlighted(bytes, tamperedIndex = -1, limit = 128) {
  const count = Math.min(bytes.length, limit);
  const parts = [];

  for (let i = 0; i < count; i++) {
    const hex = byteToHex(bytes[i]);

    if (i === tamperedIndex) {
      parts.push(`<span class="byte-tampered" title="Müdahale edilen byte (#${i})">${hex}</span>`);
    } else {
      parts.push(hex);
    }
  }

  let text = parts.join(" ");
  if (bytes.length > limit) {
    text += ` ... (+${bytes.length - limit} byte)`;
  }
  return text;
}

// 6. Byte dizisini boşluksuz, küçük harfli düz Hex metnine çevirir (3. sekme ve NIST kontrolü için).
export function bytesToCleanHex(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i++) {
    text += byteToHex(bytes[i]).toLowerCase();
  }
  return text;
}

// 7. Kullanıcının yazdığı Hex metnini tekrar byte dizisine (Uint8Array) çevirir.
export function hexToBytes(hexString, expectedByteLength = null) {
  // Boşluk ve satır sonlarını temizle, küçük harfe çevir
  const lower = hexString.toLowerCase();
  let clean = "";

  for (let i = 0; i < lower.length; i++) {
    const ch = lower[i];
    if (ch !== " " && ch !== "\n" && ch !== "\r" && ch !== "\t") {
      clean += ch;
    }
  }

  // Her byte 2 Hex karakterden oluştuğu için uzunluk çift olmalı
  if (clean.length % 2 !== 0) {
    throw new Error("Geçersiz Hex biçimi: Karakter sayısı çift olmalıdır.");
  }

  // Tüm karakterlerin 0-9 veya a-f olduğunu kontrol et
  const validChars = "0123456789abcdef";
  for (let i = 0; i < clean.length; i++) {
    if (!validChars.includes(clean[i])) {
      throw new Error("Geçersiz Hex biçimi: Yalnızca 0-9 ve a-f karakterleri kullanılmalıdır.");
    }
  }

  // Beklenen byte sayısı (örneğin blok için 16, anahtar için 32) tutuyor mu kontrol et
  const byteLength = clean.length / 2;
  if (expectedByteLength !== null && byteLength !== expectedByteLength) {
    throw new Error(
      `Uzunluk hatası: Tam olarak ${expectedByteLength} byte (${expectedByteLength * 2} Hex karakter) girmelisiniz.`
    );
  }

  // Her 2 karakterlik grubu 16 tabanından sayıya (0-255) çevir
  const bytes = new Uint8Array(byteLength);
  for (let i = 0; i < byteLength; i++) {
    const pair = clean.slice(i * 2, i * 2 + 2);
    bytes[i] = parseInt(pair, 16);
  }

  return bytes;
}