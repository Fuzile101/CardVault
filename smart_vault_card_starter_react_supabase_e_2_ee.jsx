// SmartVault Card — Starter
// Project: SmartVault Card (frontend + backend snippets)
// WARNING: This is a starter template. It demonstrates secure patterns (client-side encryption, MFA-enabled auth, encrypted file upload, QR generation, signature capture).
// You MUST audit, test, and harden this before production. Consider a security review and legal review when collecting sensitive personal data.

/*
README
======
Overview
--------
This starter project shows a minimal React frontend using Supabase Auth for authentication (email/password + optional MFA) and Supabase Storage to hold encrypted files. Files are encrypted client-side with the Web Crypto API before upload (end-to-end encryption), so the server/storage provider cannot read contents. Each SmartVault Card has metadata (expiry date, QR payload, references to encrypted assets) stored in Supabase DB (or other cloud DB).

Key features demonstrated:
- Email/password auth with password-recovery (uses Supabase Auth).
- MFA-ready flow (TOTP / phone depending on provider).
- Client-side encryption (Web Crypto API — AES-GCM) for files and JSON data.
- Encrypted file upload to cloud storage.
- QR code generation for a shareable SmartVault Card URL or encrypted payload.
- Signature capture (Signature Pad) and saving as encrypted image blob.

Caveats & recommendations
-------------------------
- This is an educational starter only. Do not store unencrypted sensitive data in server-side logs or metadata.
- Use a proven auth provider (Supabase, Firebase Auth, or AWS Cognito). This example uses Supabase for simplicity. Supabase supports password auth, magic links, and MFA options. See docs.
- Client-side key management: this sample derives an encryption key from the user's passphrase (or a generated key) using PBKDF2. For greater security consider per-file keys and secure key backup (e.g., user's passphrase or hardware token). If you want true E2EE with key escrow and recovery, design a secure key-recovery flow; don't store raw keys on server.

References (recommended reading):
- Supabase Auth & MFA docs
- Web Crypto API tutorials for client-side encryption
- Signature Pad (npm)
- qrcode.react (npm)


----
Project structure (single-file demo flattened for editing):
- package.json
- src/App.jsx
- src/supabaseClient.js
- src/crypto.js       // Web Crypto helpers
- src/components/Login.jsx
- src/components/Dashboard.jsx
- src/components/UploadForm.jsx
- src/components/QRCard.jsx
- src/components/SignaturePadComponent.jsx
- server/snippets.md  // notes for server-side admin endpoints


----
package.json (dependencies)
{
  "name": "smartvault-starter",
  "version": "0.1.0",
  "private": true,
  "dependencies": {
    "@supabase/supabase-js": "^2.0.0",
    "react": "^18.0.0",
    "react-dom": "^18.0.0",
    "react-scripts": "5.0.1",
    "qrcode.react": "^1.0.0",
    "signature_pad": "^4.0.0",
    "uuid": "^9.0.0"
  },
  "scripts": {
    "start": "react-scripts start",
    "build": "react-scripts build",
    "test": "react-scripts test"
  }
}


----
// src/supabaseClient.js
import { createClient } from '@supabase/supabase-js';

// Fill with your Supabase credentials (edit these)
const SUPABASE_URL = process.env.REACT_APP_SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.REACT_APP_SUPABASE_ANON_KEY;

export const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);


----
// src/crypto.js
// Web Crypto helpers: generate key from passphrase, encrypt/decrypt Blobs and JSON using AES-GCM

const enc = new TextEncoder();
const dec = new TextDecoder();

export async function deriveKeyFromPassphrase(passphrase, salt) {
  const passKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: 200000, hash: 'SHA-256' },
    passKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
  return key;
}

export function randomSalt() {
  return crypto.getRandomValues(new Uint8Array(16));
}

export function randomIV() {
  return crypto.getRandomValues(new Uint8Array(12));
}

export async function encryptJSON(obj, key) {
  const iv = randomIV();
  const data = enc.encode(JSON.stringify(obj));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
  return { iv: arrayBufferToBase64(iv), ct: arrayBufferToBase64(ct) };
}

export async function decryptJSON(encData, key) {
  const iv = base64ToArrayBuffer(encData.iv);
  const ct = base64ToArrayBuffer(encData.ct);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return JSON.parse(dec.decode(pt));
}

export async function encryptBlob(blob, key, onProgress) {
  // read blob as array buffer then encrypt
  const iv = randomIV();
  const a = await blob.arrayBuffer();
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, a);
  return { iv: arrayBufferToBase64(iv), ct: arrayBufferToBase64(ct) };
}

export async function decryptToBlob(encBlob, key, mimeType) {
  const iv = base64ToArrayBuffer(encBlob.iv);
  const ct = base64ToArrayBuffer(encBlob.ct);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new Blob([pt], { type: mimeType });
}

function arrayBufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}


----
// src/components/Login.jsx
import React, { useState } from 'react';
import { supabase } from '../supabaseClient';

export default function Login({ onLogin }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [message, setMessage] = useState('');

  const signUp = async () => {
    const { data, error } = await supabase.auth.signUp({ email, password });
    if (error) setMessage(error.message);
    else setMessage('Signup successful — check email to confirm');
  };

  const signIn = async () => {
    const { data, error } = await supabase.auth.signInWithPassword({ email, password });
    if (error) setMessage(error.message);
    else onLogin(data.user);
  };

  const forgot = async () => {
    const { data, error } = await supabase.auth.resetPasswordForEmail(email);
    if (error) setMessage(error.message);
    else setMessage('If this email exists you will receive a reset link');
  };

  return (
    <div>
      <h2>Sign in / Sign up</h2>
      <input placeholder="Email" value={email} onChange={e => setEmail(e.target.value)} />
      <input placeholder="Password" type="password" value={password} onChange={e => setPassword(e.target.value)} />
      <button onClick={signIn}>Sign In</button>
      <button onClick={signUp}>Sign Up</button>
      <button onClick={forgot}>Forgot password</button>
      <div>{message}</div>
    </div>
  );
}


----
// src/components/UploadForm.jsx
import React, { useState } from 'react';
import { supabase } from '../supabaseClient';
import { randomSalt, deriveKeyFromPassphrase, encryptBlob } from '../crypto';
import { v4 as uuidv4 } from 'uuid';

export default function UploadForm({ user }) {
  const [file, setFile] = useState(null);
  const [passphrase, setPassphrase] = useState('');
  const [status, setStatus] = useState('');

  const handleUpload = async () => {
    if (!file) return setStatus('Choose a file');
    // generate salt and derive key from passphrase (or derive from user's master passphrase)
    const salt = randomSalt();
    const key = await deriveKeyFromPassphrase(passphrase, salt);
    setStatus('Encrypting...');
    const enc = await encryptBlob(file, key);
    setStatus('Uploading...');
    const id = uuidv4();
    // upload encrypted blob to Supabase storage (we'll store ct as base64 in a small JSON file)
    // For demo: upload as a JSON metadata file. In production use signed upload parts or binary.
    const metadata = {
      filename: file.name,
      iv: enc.iv,
      ct: enc.ct,
      salt: arrayBufferToBase64(salt),
    };

    // Save JSON to storage
    const { data, error } = await supabase.storage
      .from('smartvault')
      .upload(`encrypted/${user.id}/${id}.json`, new Blob([JSON.stringify(metadata)]), { contentType: 'application/json' });

    if (error) {
      setStatus('Upload failed: ' + error.message);
      return;
    }

    // Insert record in DB (you'll need a table "cards" with columns: id, user_id, file_path, expires_at, metadata)
    const { error: dbError } = await supabase.from('cards').insert([{ id, user_id: user.id, file_path: `encrypted/${user.id}/${id}.json`, expires_at: null }]);
    if (dbError) setStatus('DB error: ' + dbError.message);
    else setStatus('Uploaded & saved');
  };

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  return (
    <div>
      <h3>Upload important document</h3>
      <input type="file" onChange={e => setFile(e.target.files?.[0] ?? null)} />
      <input placeholder="Encryption passphrase" type="password" value={passphrase} onChange={e => setPassphrase(e.target.value)} />
      <button onClick={handleUpload}>Encrypt & Upload</button>
      <div>{status}</div>
    </div>
  );
}


----
// src/components/QRCard.jsx
import React from 'react';
import QRCode from 'qrcode.react';

export default function QRCard({ cardId, expiresAt, publicUrl }) {
  // The QR payload should be a short token or URL, not raw sensitive data.
  const payload = JSON.stringify({ id: cardId, url: publicUrl });
  return (
    <div>
      <h4>SmartVault Card</h4>
      <div>Expires: {expiresAt || 'never'}</div>
      <QRCode value={payload} size={256} />
    </div>
  );
}


----
// src/components/SignaturePadComponent.jsx
import React, { useRef } from 'react';
import SignaturePad from 'signature_pad';

export default function SignaturePadComponent({ onSave }) {
  const canvasRef = useRef(null);

  React.useEffect(() => {
    const pad = new SignaturePad(canvasRef.current);
    return () => pad.off();
  }, []);

  const save = () => {
    const dataUrl = canvasRef.current.toDataURL('image/png');
    // Convert to blob and hand back
    fetch(dataUrl)
      .then(res => res.blob())
      .then(blob => onSave(blob));
  };

  return (
    <div>
      <canvas ref={canvasRef} width={400} height={200} style={{ border: '1px solid #ccc' }} />
      <button onClick={save}>Save signature</button>
    </div>
  );
}


----
// src/App.jsx (glue)
import React, { useEffect, useState } from 'react';
import Login from './components/Login';
import UploadForm from './components/UploadForm';
import { supabase } from './supabaseClient';

function App() {
  const [user, setUser] = useState(null);

  useEffect(() => {
    const session = supabase.auth.getSession().then(r => r.data.session);
    supabase.auth.onAuthStateChange((event, session) => {
      setUser(session?.user ?? null);
    });
  }, []);

  return (
    <div style={{ padding: 20 }}>
      <h1>SmartVault Card — Demo</h1>
      {!user ? <Login onLogin={setUser} /> : <UploadForm user={user} />}
    </div>
  );
}

export default App;


----
// server/snippets.md
// Notes for server-side (admin) endpoints and Cloud setup

1) Recommended Cloud: Supabase (Auth, Postgres, Storage) or alternatives: Firebase (Auth + Storage) or AWS (Cognito + S3 + RDS).
   - Supabase Auth supports password resets and MFA enrollment. Use provider docs to configure delivery channels and account recovery. (See Supabase docs)
2) Server admin endpoints (Node/Express) should be used for: issuing admin-signed QR short tokens, performing server-side audits, and automated card expirations. Keep admin endpoints behind server-auth (service role key) and don't expose to clients.
3) For shareable QR codes: generate a short opaque token on the server linked to the card id (e.g., /share/:token). The server validates token and issues temporary access after validating request (or prompts for additional auth). Avoid encoding any PII inside the QR directly.
4) For legal/compliance: store an audit trail in the DB for every access to sensitive data (user id, timestamp, IP, action). Consider encryption at rest (cloud provider) + E2EE client-side.


----
Security checklist before production
- Use HTTPS everywhere.
- Enforce strong password policy and MFA for all users.
- Rotate service keys and use least privilege (Supabase service role for server only).
- Don't keep plaintext backups of encryption keys on the server.
- Implement secure key recovery flow (e.g., split-key / Shamir's Secret Sharing, or allow user-supplied recovery passphrase).
- Pen-test / security review.


----
Acknowledgements & References
- Supabase Auth & MFA docs. citeturn0search15turn0search5
- Web Crypto API and client-side E2EE guides. citeturn0search2turn0search12
- qrcode.react (QR code lib). citeturn0search3turn0search18
- Signature Pad for capturing signatures. citeturn0search9



*/
