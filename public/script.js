// script.js

// Function to switch between sections (tabs)
function showSection(id) {
    document.querySelectorAll('.section').forEach(sec => sec.style.display = 'none');
    document.getElementById(id).style.display = 'block';
}

// TEXT HASHING
document.getElementById('textBtn').addEventListener('click', async () => {
    const text = document.getElementById('textInput').value;
    const algorithm = document.getElementById('textAlgo').value;
    const res = await fetch('/api/hash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, algorithm })
    });
    const data = await res.json();
    if (data.hash) {
        document.getElementById('textHash').value = data.hash;
        document.getElementById('textTime').innerText = data.time + ' ms';
    }
});

// FILE HASHING
document.getElementById('fileBtn').addEventListener('click', async () => {
    const fileInput = document.getElementById('fileInput');
    const algo = document.getElementById('fileAlgo').value;
    if (fileInput.files.length === 0) return alert('No file selected');
    const file = fileInput.files[0];
    const formData = new FormData();
    formData.append('file', file);
    formData.append('algorithm', algo);
    const res = await fetch('/api/file-hash', {
        method: 'POST',
        body: formData
    });
    const data = await res.json();
    if (data.error) { alert(data.error); return; }
    document.getElementById('fileName').innerText = data.filename;
    document.getElementById('fileSize').innerText = data.size + ' bytes';
    document.getElementById('fileHash').value = data.hash;
    document.getElementById('fileTime').innerText = data.time + ' ms';
});

// CUSTOM HASH / COLLISION
document.getElementById('customBtn').addEventListener('click', async () => {
    const inputA = document.getElementById('customInputA').value;
    const inputB = document.getElementById('customInputB').value;
    const algorithm = document.getElementById('customAlgo').value;
    const res = await fetch('/api/custom-hash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputA, inputB, algorithm })
    });
    const data = await res.json();
    if (data.error) { alert(data.error); return; }
    document.getElementById('customHashA').value = data.hashA;
    document.getElementById('customHashB').value = data.hashB;
    document.getElementById('customCollision').innerText = data.collision ? '⚠ Collision!' : 'No';
});

// PASSWORD HASHING (IN-MEMORY REGISTER/LOGIN)
document.getElementById('regBtn').addEventListener('click', async () => {
    const password = document.getElementById('regPwd').value;
    const algorithm = document.getElementById('regAlgo').value;
    const res = await fetch('/api/password/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, algorithm })
    });
    const data = await res.json();
    if (data.hash) {
        document.getElementById('regHash').value = data.hash;
        document.getElementById('loginResult').innerText = '';
    }
});
document.getElementById('loginBtn').addEventListener('click', async () => {
    const password = document.getElementById('loginPwd').value;
    const algorithm = document.getElementById('loginAlgo').value;
    const res = await fetch('/api/password/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, algorithm })
    });
    const data = await res.json();
    if (data.success === undefined) {
        alert(data.error);
    } else {
        document.getElementById('loginResult').innerText = data.success ? 'Success' : 'Fail';
    }
});

// HMAC GENERATION
document.getElementById('hmacBtn').addEventListener('click', async () => {
    const message = document.getElementById('hmacMsg').value;
    const key = document.getElementById('hmacKey').value;
    const algorithm = document.getElementById('hmacAlgo').value;
    const res = await fetch('/api/hmac', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message, key, algorithm })
    });
    const data = await res.json();
    if (data.hmac) {
        document.getElementById('hmacOutput').value = data.hmac;
    }
});

// ENCRYPTION / DECRYPTION (AES)
document.getElementById('encryptBtn').addEventListener('click', async () => {
    const text = document.getElementById('encryptText').value;
    const password = document.getElementById('encryptKey').value;
    const res = await fetch('/api/encrypt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, password })
    });
    const data = await res.json();
    if (data.iv && data.content) {
        document.getElementById('ivOutput').value = data.iv;
        document.getElementById('encryptedOutput').value = data.content;
        document.getElementById('encryptResult').style.display = 'block';
        document.getElementById('decryptedOutput').value = '';
    }
});
document.getElementById('decryptBtn').addEventListener('click', async () => {
    const iv = document.getElementById('ivOutput').value;
    const content = document.getElementById('encryptedOutput').value;
    const password = document.getElementById('encryptKey').value;
    const res = await fetch('/api/decrypt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ iv, content, password })
    });
    const data = await res.json();
    if (data.text) {
        document.getElementById('decryptedOutput').value = data.text;
    }
});
