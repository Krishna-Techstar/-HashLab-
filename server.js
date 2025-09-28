// server.js
const express = require('express');
const multer = require('multer');
const bodyParser = require('body-parser');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const argon2 = require('argon2');
const cors = require('cors');
const { promisify } = require('util');

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// In-memory store for password (demo purposes)
let storedHash = null;

// Utility: compute hash (text or buffer) using crypto or other libs
function computeHash(algorithm, data) {
    let algo = algorithm.toLowerCase();
    if (algo.startsWith('sha')) {
        algo = algo.replace(/-/g, '');
        return crypto.createHash(algo).update(data).digest('hex');
    } else if (algo === 'md5') {
        return crypto.createHash('md5').update(data).digest('hex');
    } else if (algo === 'sha1') {
        return crypto.createHash('sha1').update(data).digest('hex');
    } else if (algo.includes('ripemd')) {
        return crypto.createHash('ripemd160').update(data).digest('hex');
    } else if (algo === 'blake3') {
        const blake3 = require('blake3');
        return blake3.hash(data).toString('hex');
    } else {
        throw new Error('Unsupported algorithm: ' + algorithm);
    }
}

// Custom simple hash functions
function djb2(str) {
    var hash = 5381;
    for (let i = 0; i < str.length; i++) {
        hash = ((hash << 5) + hash) + str.charCodeAt(i);
    }
    return hash >>> 0; // Unsigned 32-bit
}
function xorHash(str) {
    let hash = 0;
    for (let char of str) {
        hash ^= char.charCodeAt(0);
    }
    return hash;
}
function divisionHash(str) {
    let sum = 0;
    for (let char of str) {
        sum += char.charCodeAt(0);
    }
    return sum % 256;
}
function multiplicationHash(str) {
    let sum = 1;
    for (let char of str) {
        sum = (sum * char.charCodeAt(0)) % 1000003;
    }
    return sum;
}
function midSquareHash(str) {
    let num = 0;
    for (let char of str) {
        num += char.charCodeAt(0);
    }
    let sq = num * num;
    let sqStr = sq.toString();
    if (sqStr.length < 3) return 0;
    return sqStr.slice(Math.floor((sqStr.length - 2) / 2), Math.floor((sqStr.length + 2) / 2));
}

// TEXT HASHING (including password hashes)
app.post('/api/hash', async (req, res) => {
    try {
        const { text, algorithm } = req.body;
        const start = Date.now();
        let hashResult;

        // Handle password hashing algorithms separately
        if (algorithm === 'bcrypt') {
            hashResult = await bcrypt.hash(text, 10);
        } else if (algorithm === 'argon2') {
            hashResult = await argon2.hash(text);
        } else if (algorithm === 'scrypt') {
            const key = await promisify(crypto.scrypt)(text, 'salt', 64);
            hashResult = key.toString('hex');
        } else {
            // Standard hashing
            hashResult = computeHash(algorithm, text);
        }

        const time = Date.now() - start;
        res.json({ hash: hashResult, time: time });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// FILE HASHING
const upload = multer();
app.post('/api/file-hash', upload.single('file'), (req, res) => {
    try {
        const algorithm = req.body.algorithm;
        const file = req.file;
        if (!file) {
            return res.status(400).json({ error: 'No file uploaded' });
        }
        // Reject unsupported algorithms for files (like password hashes)
        if (['bcrypt','argon2','scrypt'].includes(algorithm)) {
            return res.status(400).json({ error: 'Password hashing not supported for files' });
        }
        const start = Date.now();
        let hash;
        // CRC32 using crc-32 library
        if (algorithm.toLowerCase() === 'crc32') {
            const CRC32 = require('crc-32');
            hash = (CRC32.buf(file.buffer) >>> 0).toString(16);
        } else {
            hash = computeHash(algorithm, file.buffer);
        }
        const time = Date.now() - start;
        res.json({
            filename: file.originalname,
            size: file.size,
            hash: hash,
            time: time
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// CUSTOM HASH / COLLISION
app.post('/api/custom-hash', (req, res) => {
    const { inputA, inputB, algorithm } = req.body;
    let hashA, hashB;
    if (algorithm === 'DJB2') {
        hashA = djb2(inputA).toString();
        hashB = djb2(inputB).toString();
    } else if (algorithm === 'XOR') {
        hashA = xorHash(inputA).toString();
        hashB = xorHash(inputB).toString();
    } else if (algorithm === 'Division') {
        hashA = divisionHash(inputA).toString();
        hashB = divisionHash(inputB).toString();
    } else if (algorithm === 'Multiplication') {
        hashA = multiplicationHash(inputA).toString();
        hashB = multiplicationHash(inputB).toString();
    } else if (algorithm === 'MidSquare') {
        hashA = midSquareHash(inputA).toString();
        hashB = midSquareHash(inputB).toString();
    } else {
        return res.status(400).json({ error: 'Unsupported custom algorithm' });
    }
    const collision = (hashA === hashB);
    res.json({ hashA, hashB, collision });
});

// PASSWORD HASH SIMULATION (REGISTER and LOGIN)
app.post('/api/password/register', async (req, res) => {
    try {
        const { password, algorithm } = req.body;
        let hash;
        if (algorithm === 'bcrypt') {
            hash = await bcrypt.hash(password, 10);
        } else if (algorithm === 'argon2') {
            hash = await argon2.hash(password);
        } else if (algorithm === 'scrypt') {
            const key = await promisify(crypto.scrypt)(password, 'salt', 64);
            hash = key.toString('hex');
        } else {
            return res.status(400).json({ error: 'Unsupported password algorithm' });
        }
        storedHash = hash; // store the hash in memory
        res.json({ hash });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.post('/api/password/login', async (req, res) => {
    try {
        const { password, algorithm } = req.body;
        if (!storedHash) {
            return res.status(400).json({ error: 'No password registered' });
        }
        let match;
        if (algorithm === 'bcrypt') {
            match = await bcrypt.compare(password, storedHash);
        } else if (algorithm === 'argon2') {
            match = await argon2.verify(storedHash, password);
        } else if (algorithm === 'scrypt') {
            const key = await promisify(crypto.scrypt)(password, 'salt', 64);
            match = (key.toString('hex') === storedHash);
        } else {
            return res.status(400).json({ error: 'Unsupported password algorithm' });
        }
        res.json({ success: match });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// HMAC GENERATION
app.post('/api/hmac', (req, res) => {
    try {
        const { message, key, algorithm } = req.body;
        // Normalize algorithm for crypto (e.g. remove hyphens)
        const algo = algorithm.replace(/-/g, '').toLowerCase();
        const hmac = crypto.createHmac(algo, key).update(message).digest('hex');
        res.json({ hmac });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ENCRYPTION / DECRYPTION (AES-256-CBC)
const aesAlgo = 'aes-256-cbc';
function encrypt(text, password) {
    const iv = crypto.randomBytes(16);
    const key = crypto.createHash('sha256').update(String(password)).digest();
    const cipher = crypto.createCipheriv(aesAlgo, key, iv);
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return { iv: iv.toString('hex'), content: encrypted.toString('hex') };
}
function decrypt(encrypted, password) {
    const iv = Buffer.from(encrypted.iv, 'hex');
    const key = crypto.createHash('sha256').update(String(password)).digest();
    const decipher = crypto.createDecipheriv(aesAlgo, key, iv);
    const decrypted = Buffer.concat([decipher.update(Buffer.from(encrypted.content, 'hex')), decipher.final()]);
    return decrypted.toString();
}
app.post('/api/encrypt', (req, res) => {
    try {
        const { text, password } = req.body;
        const encrypted = encrypt(text, password);
        res.json(encrypted);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});
app.post('/api/decrypt', (req, res) => {
    try {
        const { iv, content, password } = req.body;
        const decrypted = decrypt({ iv, content }, password);
        res.json({ text: decrypted });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Serve static files from "public" directory (where index.html, CSS, JS are located)
app.use(express.static('public'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`HashLab server listening on port ${PORT}`));
