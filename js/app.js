// Ana Uygulama Kontrolcüsü: Arayüz Olayları, 3 Sekme ve Sekmeler Arası Köprüler
import {
  readFileAsBytes,
  downloadBytes,
  bytesToHex,
  bytesToHexHighlighted,
  bytesToCleanHex,
  hexToBytes
} from "./hex_utils.js";
import {
  SALT_LENGTH,
  IV_GCM_LENGTH,
  IV_CBC_LENGTH,
  encryptFileGCM,
  decryptFileGCM,
  encryptFileCBC,
  decryptFileCBC,
  tamperPacketByte,
  deriveRawAesKeyBytes
} from "./crypto_webapi.js";
import {
  NIST_AES256_VECTOR,
  encryptBlockAES256WithTrace,
  pkcs7Pad
} from "./aes_manual.js";

// ==================== UYGULAMA DURUM DEĞİŞKENLERİ ====================

// 1. Sekme (Belge Kasası) durumu
let selectedFile = null;
let selectedFileBytes = null;
let lastVaultSalt = null;

// 2. Sekme (Bütünlük Laboratuvarı) durumu
const labState = {
  password: "",
  cbcPacked: null,
  gcmPacked: null,
  isTampered: false
};

// 3. Sekme (Sıfırdan AES-256) durumu
const aesState = {
  trace: [],
  currentIndex: 0,
  sourceNote: "NIST FIPS-197 Ek C.3 Test Vektörü"
};

// ==================== GENEL ARAYÜZ YARDIMCILARI ====================

// Tarayıcının yerleşik Web Crypto API desteğini kontrol eder
function checkCryptoEnvironment() {
  const badge = document.getElementById("env-status");

  if (window.isSecureContext && window.crypto && window.crypto.subtle) {
    badge.textContent = "Web Crypto API Hazır (Güvenli Bağlam)";
    badge.className = "status-pill status-ok";
  } else {
    badge.textContent = "Uyarı: Live Server / localhost ile açın!";
    badge.className = "status-pill status-err";
  }
}

// İstenen sekmeyi aktif yapar (hem tıklamadan hem köprü butonlarından çağrılır)
function activateTab(tabName) {
  const buttons = document.querySelectorAll(".tab-btn");
  const panels = document.querySelectorAll(".tab-panel");

  for (let i = 0; i < buttons.length; i++) {
    if (buttons[i].dataset.tab === tabName) {
      buttons[i].classList.add("active");
    } else {
      buttons[i].classList.remove("active");
    }
  }

  for (let i = 0; i < panels.length; i++) {
    if (panels[i].id === `panel-${tabName}`) {
      panels[i].classList.add("active");
    } else {
      panels[i].classList.remove("active");
    }
  }
}

// Üst sekme butonlarına tıklama olaylarını bağlar
function initTabs() {
  const buttons = document.querySelectorAll(".tab-btn");
  for (let i = 0; i < buttons.length; i++) {
    buttons[i].addEventListener("click", function () {
      activateTab(this.dataset.tab);
    });
  }
}

// Parola alanlarındaki Göster / Gizle butonlarını bağlar
function initPasswordToggles() {
  const buttons = document.querySelectorAll(".toggle-pw");

  for (let i = 0; i < buttons.length; i++) {
    buttons[i].addEventListener("click", function () {
      const input = document.getElementById(this.dataset.target);
      if (input.type === "password") {
        input.type = "text";
        this.textContent = "Gizle";
      } else {
        input.type = "password";
        this.textContent = "Göster";
      }
    });
  }
}

// Uyarı/sonuç kutularına güvenli biçimde başlık ve gövde metni yazar
function renderResultBox(element, title, bodyText, alertType) {
  element.className = `alert alert-${alertType}`;
  element.textContent = "";

  const strong = document.createElement("strong");
  strong.className = "result-title";
  strong.textContent = title;
  element.appendChild(strong);

  if (bodyText) {
    const body = document.createElement("div");
    body.className = "result-body";
    body.textContent = bodyText;
    element.appendChild(body);
  }
}

// ==================== 3. SEKME YARDIMCILARI (SIFIRDAN AES-256) ====================

// Seçili adımdaki 4x4 durum matrisini ekrana çizer ve değişen hücreleri vurgular
function renderAesStep() {
  if (aesState.trace.length === 0) return;

  const step = aesState.trace[aesState.currentIndex];
  let prevStep = null;
  if (aesState.currentIndex > 0) {
    prevStep = aesState.trace[aesState.currentIndex - 1];
  }

  document.getElementById("aes-step-counter").textContent =
    `Adım ${aesState.currentIndex} / ${aesState.trace.length - 1}`;
  document.getElementById("aes-step-title").textContent = step.title;
  document.getElementById("aes-step-desc").textContent = step.desc;
  document.getElementById("aes-step-hex").textContent = bytesToHex(step.state, 16);

  const matrixEl = document.getElementById("aes-matrix");
  matrixEl.textContent = "";

  // AES matrisi sütun bazlı tutulduğu için hücre indeksi: row + col * 4
  for (let row = 0; row < 4; row++) {
    for (let col = 0; col < 4; col++) {
      const idx = row + col * 4;
      const val = step.state[idx];

      const cell = document.createElement("div");
      cell.className = "cell";

      if (prevStep && prevStep.state[idx] !== val) {
        cell.classList.add("cell-changed");
      }

      cell.textContent = val.toString(16).padStart(2, "0").toUpperCase();
      cell.title = `Satır ${row}, Sütun ${col} (Byte #${idx})`;
      matrixEl.appendChild(cell);
    }
  }
}

// 3. sekmedeki Hex blok ve anahtarı okuyup sıfırdan 14 turlu AES-256 çalıştırır
function runManualAes256(sourceLabel = null) {
  const inputHexEl = document.getElementById("aes-input-hex");
  const keyHexEl = document.getElementById("aes-key-hex");
  const summaryEl = document.getElementById("aes-summary");

  if (sourceLabel) {
    aesState.sourceNote = sourceLabel;
  }

  try {
    const blockBytes = hexToBytes(inputHexEl.value, 16);
    const keyBytes = hexToBytes(keyHexEl.value, 32);

    const result = encryptBlockAES256WithTrace(blockBytes, keyBytes);
    aesState.trace = result.trace;
    aesState.currentIndex = 0;
    renderAesStep();

    const outHex = bytesToCleanHex(result.ciphertext);
    const isNistPlaintext = bytesToCleanHex(blockBytes) === NIST_AES256_VECTOR.plaintextHex;
    const isNistKey = bytesToCleanHex(keyBytes) === NIST_AES256_VECTOR.keyHex;

    if (isNistPlaintext && isNistKey && outHex === NIST_AES256_VECTOR.expectedCiphertextHex) {
      summaryEl.className = "alert alert-ok";
      summaryEl.textContent =
        `NIST FIPS-197 Ek C.3 DOĞRULANDI! 14 tur sonucu: ${outHex.toUpperCase()} ` +
        `(Resmi standart çıktısıyla birebir eşleşti). "Sonraki Adım" veya "Sonuç (Tur 14)" ile inceleyin.`;
    } else {
      summaryEl.className = "alert alert-ok";
      summaryEl.textContent =
        `Kaynak: ${aesState.sourceNote} | 14 tur başarıyla hesaplandı. ` +
        `Final Şifreli Blok: ${outHex.toUpperCase()}`;
    }
  } catch (err) {
    summaryEl.className = "alert alert-err";
    summaryEl.textContent = `Girdi Hatası: ${err.message}`;
  }
}

// ==================== 1. SEKME: GÜVENLİ BELGE KASASI ====================

function initVaultTab() {
  const fileInput = document.getElementById("vault-file");
  const fileNameEl = document.getElementById("vault-file-name");
  const fileMetaEl = document.getElementById("vault-file-meta");
  const passwordInput = document.getElementById("vault-password");
  const btnEncrypt = document.getElementById("btn-encrypt");
  const btnDecrypt = document.getElementById("btn-decrypt");
  const btnSendToLab = document.getElementById("btn-send-to-lab");
  const btnSendToAes = document.getElementById("btn-send-to-aes");
  const hexRawEl = document.getElementById("vault-hex-raw");
  const hexEncEl = document.getElementById("vault-hex-enc");
  const logEl = document.getElementById("vault-log");

  function setLog(message, type = "info") {
    logEl.textContent = message;
    logEl.className = `alert alert-${type}`;
  }

  // Dosya seçildiğinde baytları oku ve ilk 64 baytı Hex olarak göster
  fileInput.addEventListener("change", async function () {
    const file = fileInput.files[0];
    if (!file) return;

    selectedFile = file;
    selectedFileBytes = await readFileAsBytes(file);
    lastVaultSalt = null; // Yeni dosya seçildiği için önceki şifreleme Salt'ını sıfırla

    const fileType = file.type || "Bilinmiyor";
    fileNameEl.textContent = file.name;
    fileMetaEl.textContent = `Boyut: ${file.size.toLocaleString("tr-TR")} byte | Tür: ${fileType}`;

    if (file.name.endsWith(".enc")) {
      hexEncEl.textContent = bytesToHex(selectedFileBytes, 64);
      hexRawEl.textContent = "Çözme işlemi bekleniyor...";
      setLog("Şifreli .enc dosyası yüklendi. Parolayı girip '.enc Dosyasını Çöz' butonuna basın.", "info");
    } else {
      hexRawEl.textContent = bytesToHex(selectedFileBytes, 64);
      hexEncEl.textContent = "Şifreleme bekleniyor...";
      setLog("Dosya tarayıcı belleğine alındı. Şifreleyebilir veya alttaki butonlarla 2. ve 3. sekmeye aktarabilirsiniz.", "info");
    }
  });

  // ŞİFRELE BUTONU (AES-256-GCM)
  btnEncrypt.addEventListener("click", async function () {
    const password = passwordInput.value;

    if (!selectedFile || !selectedFileBytes) {
      setLog("Lütfen önce şifrelemek için bir dosya seçin.", "err");
      return;
    }
    if (!password) {
      setLog("Lütfen anahtar türetmek için bir parola girin.", "err");
      return;
    }

    try {
      setLog("PBKDF2 ile 256-bit anahtar türetiliyor ve AES-256-GCM şifrelemesi yapılıyor...", "info");
      const startTime = performance.now();

      const result = await encryptFileGCM(selectedFileBytes, password);
      lastVaultSalt = result.salt; // 3. sekme köprüsünde aynı anahtarı kullanmak için sakla
      const elapsed = (performance.now() - startTime).toFixed(1);

      hexRawEl.textContent = bytesToHex(selectedFileBytes, 64);
      hexEncEl.textContent = bytesToHex(result.packedBytes, 64);

      const outName = `${selectedFile.name}.enc`;
      downloadBytes(result.packedBytes, outName);

      setLog(
        `Başarılı (${elapsed} ms)! Paket oluşturuldu ve '${outName}' indirildi. ` +
        `[Salt: 16 B | IV: 12 B | Şifreli Veri: ${result.ciphertextLength} B | Auth Tag: 16 B | Toplam: ${result.packedBytes.length} B]`,
        "ok"
      );
    } catch (err) {
      setLog(`Şifreleme hatası: ${err.message}`, "err");
    }
  });

  // ÇÖZ BUTONU (AES-256-GCM + Auth Tag Doğrulama)
  btnDecrypt.addEventListener("click", async function () {
    const password = passwordInput.value;

    if (!selectedFile || !selectedFileBytes) {
      setLog("Lütfen önce çözmek için bir .enc dosyası seçin.", "err");
      return;
    }
    if (!password) {
      setLog("Lütfen şifrelerken kullandığınız parolayı girin.", "err");
      return;
    }

    try {
      setLog("Anahtar yeniden türetiliyor ve Auth Tag bütünlük mührü kontrol ediliyor...", "info");
      const startTime = performance.now();

      const decryptedBytes = await decryptFileGCM(selectedFileBytes, password);
      const elapsed = (performance.now() - startTime).toFixed(1);

      hexRawEl.textContent = bytesToHex(decryptedBytes, 64);
      hexEncEl.textContent = bytesToHex(selectedFileBytes, 64);

      let outName;
      if (selectedFile.name.endsWith(".enc")) {
        outName = selectedFile.name.slice(0, -4);
      } else {
        outName = `cozulmus_${selectedFile.name}`;
      }
      downloadBytes(decryptedBytes, outName);

      setLog(
        `Bütünlük doğrulandı ve dosya çözüldü (${elapsed} ms)! Auth Tag eşleşti, '${outName}' indirildi.`,
        "ok"
      );
    } catch (err) {
      hexRawEl.textContent = "ERİŞİM REDDEDİLDİ (Auth Tag uyuşmazlığı)";
      setLog(err.message, "err");
    }
  });

  // KÖPRÜ 1 -> 2: Düz metin (.txt) dosyasını 2. sekmedeki laboratuvara aktarır
  btnSendToLab.addEventListener("click", function () {
    if (!selectedFile || !selectedFileBytes) {
      setLog("2. sekmeye aktarmak için önce bir .txt dosyası seçin.", "err");
      return;
    }

    const nameLower = selectedFile.name.toLowerCase();
    const isEncryptedFile = nameLower.endsWith(".enc");
    const isTextFile = nameLower.endsWith(".txt") || selectedFile.type.startsWith("text/");

    if (isEncryptedFile || !isTextFile) {
      setLog(
        `'${selectedFile.name}' düz metin (.txt) dosyası değil. 2. sekmede CBC bozulmasını gözle okumak için yalnızca .txt dosyaları aktarılır; bu dosya için 3. sekme köprüsünü kullanabilirsiniz.`,
        "warn"
      );
      return;
    }

    let previewText = new TextDecoder("utf-8").decode(selectedFileBytes);
    if (previewText.length > 600) {
      previewText = previewText.slice(0, 600);
    }

    document.getElementById("lab-plaintext").value = previewText;
    if (passwordInput.value) {
      document.getElementById("lab-password").value = passwordInput.value;
    }

    // 2. sekmedeki önceki laboratuvar verilerini temizle
    labState.cbcPacked = null;
    labState.gcmPacked = null;
    labState.isTampered = false;
    document.getElementById("lab-cbc-hex").textContent = "Şifreleme bekleniyor...";
    document.getElementById("lab-gcm-hex").textContent = "Şifreleme bekleniyor...";

    const infoMsg = "Şimdi '1. İki Modda Şifrele' butonuna basarak kendi belgeniz üzerinde CBC vs. GCM testini başlatın.";
    renderResultBox(document.getElementById("lab-cbc-result"), `1. Sekmeden Aktarıldı: ${selectedFile.name}`, infoMsg, "info");
    renderResultBox(document.getElementById("lab-gcm-result"), `1. Sekmeden Aktarıldı: ${selectedFile.name}`, infoMsg, "info");

    activateTab("lab");
  });

  // KÖPRÜ 1 -> 3: Seçili dosyanın ilk 16 baytını ve paroladan türetilen 256-bit anahtarı aktarır
  btnSendToAes.addEventListener("click", async function () {
    const password = passwordInput.value;

    if (!selectedFile || !selectedFileBytes) {
      setLog("3. sekmeye aktarmak için önce herhangi bir dosya seçin.", "err");
      return;
    }
    if (!password) {
      setLog(
        "Lütfen önce 1. sekmede bir parola girin; 3. sekmede bu paroladan türetilen AES-256 anahtarı kullanılacak.",
        "err"
      );
      return;
    }

    try {
      let firstBlock;
      let padInfo = "";

      if (selectedFileBytes.length >= 16) {
        firstBlock = selectedFileBytes.slice(0, 16);
      } else {
        firstBlock = pkcs7Pad(selectedFileBytes).slice(0, 16);
        padInfo = " (PKCS#7 ile 16 bayta tamamlandı)";
      }

      // 1. sekmede az önce şifreleme yapıldıysa birebir aynı Salt'ı kullan, yoksa yeni Salt üret
      let saltToUse;
      let keyNote;

      if (lastVaultSalt !== null) {
        saltToUse = lastVaultSalt;
        keyNote = "1. sekmedeki şifrelemenin birebir aynı PBKDF2 anahtarı";
      } else {
        saltToUse = window.crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
        keyNote = "parolanızdan PBKDF2 ile türetilen yeni 256-bit anahtar";
      }

      const rawKeyBytes = await deriveRawAesKeyBytes(password, saltToUse);

      document.getElementById("aes-input-hex").value = bytesToCleanHex(firstBlock);
      document.getElementById("aes-key-hex").value = bytesToCleanHex(rawKeyBytes);

      activateTab("internals");
      runManualAes256(`'${selectedFile.name}' ilk 16 byte${padInfo} + ${keyNote}`);
    } catch (err) {
      setLog(`3. sekmeye aktarma hatası: ${err.message}`, "err");
    }
  });
}

// ==================== 2. SEKME: BÜTÜNLÜK LABORATUVARI (CBC vs. GCM) ====================

function initLabTab() {
  const plaintextInput = document.getElementById("lab-plaintext");
  const passwordInput = document.getElementById("lab-password");
  const btnEncrypt = document.getElementById("btn-lab-encrypt");
  const btnTamper = document.getElementById("btn-lab-tamper");
  const btnDecrypt = document.getElementById("btn-lab-decrypt");

  const cbcHexEl = document.getElementById("lab-cbc-hex");
  const gcmHexEl = document.getElementById("lab-gcm-hex");
  const cbcResultEl = document.getElementById("lab-cbc-result");
  const gcmResultEl = document.getElementById("lab-gcm-result");

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  // İki panele aynı uyarıyı tek seferde yazan yardımcı
  function setBothLabResults(title, bodyText, alertType) {
    renderResultBox(cbcResultEl, title, bodyText, alertType);
    renderResultBox(gcmResultEl, title, bodyText, alertType);
  }

  // ADIM 1: Aynı metni sırayla CBC ve GCM ile şifrele
  btnEncrypt.addEventListener("click", async function () {
    const plaintext = plaintextInput.value;
    const password = passwordInput.value;

    if (!plaintext.trim()) {
      setBothLabResults("Eksik Girdi", "Lütfen test belgesi alanına bir metin yazın.", "err");
      return;
    }
    if (!password) {
      setBothLabResults("Eksik Parola", "Lütfen ortak parola alanını doldurun.", "err");
      return;
    }

    const plainBytes = encoder.encode(plaintext);

    const cbcRes = await encryptFileCBC(plainBytes, password);
    const gcmRes = await encryptFileGCM(plainBytes, password);

    labState.password = password;
    labState.cbcPacked = cbcRes.packedBytes;
    labState.gcmPacked = gcmRes.packedBytes;
    labState.isTampered = false;

    cbcHexEl.innerHTML = bytesToHexHighlighted(labState.cbcPacked, -1, 128);
    gcmHexEl.innerHTML = bytesToHexHighlighted(labState.gcmPacked, -1, 128);

    renderResultBox(
      cbcResultEl,
      `AES-256-CBC ile şifrelendi (${labState.cbcPacked.length} byte)`,
      "Paket: [16B Salt | 16B IV | Şifreli Veri] — Auth Tag YOK. Şimdi 2. butonla 1 byte bozun veya 3. butonla temiz çözümü görün.",
      "info"
    );
    renderResultBox(
      gcmResultEl,
      `AES-256-GCM ile şifrelendi (${labState.gcmPacked.length} byte)`,
      "Paket: [16B Salt | 12B IV | Şifreli Veri | 16B Auth Tag]. Şimdi 2. butonla 1 byte bozun veya 3. butonla temiz çözümü görün.",
      "info"
    );
  });

  // ADIM 2: Her iki şifreli pakette 1 byte (1 bit) boz
  btnTamper.addEventListener("click", function () {
    if (!labState.cbcPacked || !labState.gcmPacked) {
      setBothLabResults("Önce Şifreleyin", "Müdahale yapmadan önce '1. İki Modda Şifrele' butonuna basın.", "err");
      return;
    }

    if (labState.isTampered) {
      setBothLabResults("Saldırı Zaten Uygulandı", "Paket zaten 1 byte bozuldu. Şimdi '3. İkisini de Çöz ve Karşılaştır' butonuna basın.", "warn");
      return;
    }

    const cbcTamper = tamperPacketByte(labState.cbcPacked, SALT_LENGTH + IV_CBC_LENGTH);
    const gcmTamper = tamperPacketByte(labState.gcmPacked, SALT_LENGTH + IV_GCM_LENGTH);

    labState.cbcPacked = cbcTamper.modifiedBytes;
    labState.gcmPacked = gcmTamper.modifiedBytes;
    labState.isTampered = true;

    cbcHexEl.innerHTML = bytesToHexHighlighted(labState.cbcPacked, cbcTamper.targetIndex, 128);
    gcmHexEl.innerHTML = bytesToHexHighlighted(labState.gcmPacked, gcmTamper.targetIndex, 128);

    renderResultBox(
      cbcResultEl,
      "1-BYTE SALDIRISI UYGULANDI (Kırmızı İşaretli Byte)",
      `${cbcTamper.region} içindeki #${cbcTamper.targetIndex}. byte: 0x${cbcTamper.oldHex} -> 0x${cbcTamper.newHex} yapıldı. Şimdi 3. butona basın.`,
      "warn"
    );
    renderResultBox(
      gcmResultEl,
      "1-BYTE SALDIRISI UYGULANDI (Kırmızı İşaretli Byte)",
      `${gcmTamper.region} içindeki #${gcmTamper.targetIndex}. byte: 0x${gcmTamper.oldHex} -> 0x${gcmTamper.newHex} yapıldı. Şimdi 3. butona basın.`,
      "warn"
    );
  });

  // ADIM 3: İki paketi de çöz ve CBC ile GCM tepkilerini yan yana göster
  btnDecrypt.addEventListener("click", async function () {
    if (!labState.cbcPacked || !labState.gcmPacked) {
      setBothLabResults("Önce Şifreleyin", "Lütfen önce '1. İki Modda Şifrele' butonuna basın.", "err");
      return;
    }

    // Sol panel: AES-256-CBC çözme
    try {
      const cbcPlainBytes = await decryptFileCBC(labState.cbcPacked, labState.password);
      const cbcText = decoder.decode(cbcPlainBytes);

      if (labState.isTampered) {
        renderResultBox(
          cbcResultEl,
          "BÜTÜNLÜK İHLALİ FARK EDİLMEDİ! CBC hata vermeden bozuk metni açtı:",
          cbcText,
          "warn"
        );
      } else {
        renderResultBox(cbcResultEl, "Temiz Çözme Başarılı (Müdahale Yok):", cbcText, "ok");
      }
    } catch (err) {
      renderResultBox(cbcResultEl, "CBC Çözme Hatası (Dolgu Bozuldu):", err.message, "err");
    }

    // Sağ panel: AES-256-GCM çözme
    try {
      const gcmPlainBytes = await decryptFileGCM(labState.gcmPacked, labState.password);
      const gcmText = decoder.decode(gcmPlainBytes);
      renderResultBox(gcmResultEl, "Bütünlük Doğrulandı (Auth Tag Eşleşti):", gcmText, "ok");
    } catch (err) {
      renderResultBox(
        gcmResultEl,
        "SALDIRI ENGELLENDİ! GCM bütünlük ihlalini yakaladı ve veriyi reddetti:",
        "16 baytlık Auth Tag eşleşmediği için AES-256-GCM bozuk tek bir karakter bile ekrana vermedi.",
        "err"
      );
    }
  });
}

// ==================== 3. SEKME: SIFIRDAN AES-256 OLAYLARI ====================

function initInternalsTab() {
  document.getElementById("btn-aes-run").addEventListener("click", function () {
    runManualAes256("Manuel Hex Girdisi");
  });

  document.getElementById("btn-aes-prev").addEventListener("click", function () {
    if (aesState.currentIndex > 0) {
      aesState.currentIndex--;
      renderAesStep();
    }
  });

  document.getElementById("btn-aes-next").addEventListener("click", function () {
    if (aesState.currentIndex < aesState.trace.length - 1) {
      aesState.currentIndex++;
      renderAesStep();
    }
  });

  document.getElementById("btn-aes-last").addEventListener("click", function () {
    if (aesState.trace.length === 0) {
      runManualAes256();
    }
    if (aesState.trace.length > 0) {
      aesState.currentIndex = aesState.trace.length - 1;
      renderAesStep();
    }
  });

  document.getElementById("btn-aes-nist").addEventListener("click", function () {
    document.getElementById("aes-input-hex").value = NIST_AES256_VECTOR.plaintextHex;
    document.getElementById("aes-key-hex").value = NIST_AES256_VECTOR.keyHex;
    runManualAes256("NIST FIPS-197 Ek C.3 Test Vektörü");
  });

  // Sayfa ilk açıldığında NIST vektörünü otomatik hesapla
  runManualAes256("NIST FIPS-197 Ek C.3 Test Vektörü");
}

// ==================== BAŞLATMA ====================
checkCryptoEnvironment();
initTabs();
initPasswordToggles();
initVaultTab();
initLabTab();
initInternalsTab();