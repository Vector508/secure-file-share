async function encryptAndUpload() {
  const fileInput = document.getElementById("file");
  if (!fileInput.files.length) return alert("Select a file first");
  const file = fileInput.files[0];

  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const fileData = await file.arrayBuffer();
  const encryptedData = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    fileData
  );

  const keyRaw = await crypto.subtle.exportKey("raw", aesKey);
  const publicKeyPEM = await fetch("/server_public.pem").then(r => r.text());
  const publicKey = await crypto.subtle.importKey(
    "spki",
    pemToArrayBuffer(publicKeyPEM),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"]
  );
  const encryptedKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, keyRaw);

  const blob = new Blob([iv, encryptedData]);
  const formData = new FormData();
  formData.append("file", new File([blob], file.name));
  formData.append("encrypted_key", arrayBufferToBase64(encryptedKey));
  await fetch("/upload", { method: "POST", body: formData });
  location.reload();
}

function pemToArrayBuffer(pem) {
  const b64 = pem.replace(/-----.*-----/g, "").replace(/\s/g, "");
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}
function arrayBufferToBase64(buffer) {
  let binary = "";
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}
