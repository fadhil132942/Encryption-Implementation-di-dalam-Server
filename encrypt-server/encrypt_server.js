// ====== ENCRYPT SERVER ======
const express = require("express");
const fs = require("fs");
const crypto = require("crypto");
const path = require("path");

const app = express();
app.use(express.json());

// ====== LOAD PUBLIC KEY ======
const publicKey = fs.readFileSync(path.join(__dirname, "../keys/public.pem"), "utf8");

// ====== ROUTE 1: Enkripsi Pesan ======
app.post("/encrypt", (req, res) => {
  try {
    const { message } = req.body;

    if (!message) {
      return res.status(400).json({ error: "Pesan tidak ditemukan di body request!" });
    }

    // Enkripsi dengan public key (OAEP padding)
    const encryptedBuffer = crypto.publicEncrypt(
      {
        key: publicKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      },
      Buffer.from(message, "utf8")
    );

    const encryptedBase64 = encryptedBuffer.toString("base64");

    console.log("✅ Pesan terenkripsi:", encryptedBase64);
    res.json({ encryptedMessage: encryptedBase64 });
  } catch (err) {
    console.error("❌ Gagal mengenkripsi:", err.message);
    res.status(500).json({ error: "Gagal mengenkripsi pesan" });
  }
});

// ====== ROUTE 2: Test Cepat ======
app.get("/test", (req, res) => {
  const message = "Pesan rahasia Jibran!";
  const encrypted = crypto.publicEncrypt(
    {
      key: publicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    },
    Buffer.from(message, "utf8")
  ).toString("base64");

  res.json({ original: message, encrypted });
});

// ====== JALANKAN SERVER ======
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`🔒 Encrypt server running on port ${PORT}`);
});
