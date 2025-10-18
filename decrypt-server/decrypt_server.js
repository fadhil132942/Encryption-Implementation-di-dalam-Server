// ====== DECRYPT SERVER ======
const express = require("express");
const fs = require("fs");
const crypto = require("crypto");
const path = require("path");

const app = express();
app.use(express.json());

// ====== LOAD PRIVATE KEY ======
const privateKey = fs.readFileSync(path.join(__dirname, "../keys/private.pem"), "utf8");

// ====== ROUTE: Dekripsi Pesan ======
app.post("/decrypt", (req, res) => {
  try {
    const { encryptedMessage } = req.body;

    if (!encryptedMessage) {
      return res.status(400).json({ error: "encryptedMessage tidak ditemukan di body request!" });
    }

    // Konversi Base64 → Buffer
    const encryptedBuffer = Buffer.from(encryptedMessage, "base64");

    // Dekripsi dengan private key (harus cocok padding-nya)
    const decryptedBuffer = crypto.privateDecrypt(
      {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      },
      encryptedBuffer
    );

    const decryptedMessage = decryptedBuffer.toString("utf8");

    console.log("✅ Pesan berhasil didekripsi:", decryptedMessage);
    res.json({ decryptedMessage });
  } catch (err) {
    console.error("❌ Gagal mendekripsi:", err.message);
    res.status(500).json({ error: "Gagal mendekripsi pesan" });
  }
});

// ====== JALANKAN SERVER ======
const PORT = 4000;
app.listen(PORT, () => {
  console.log(`🔓 Decrypt server running on port ${PORT}`);
});
