/* global openpgp */

let appConfig = null;

window.showTab = function(tabId) {
    document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
    const activeBtn = document.getElementById(`tab-${tabId}`);
    if (activeBtn) activeBtn.classList.add('active');

    document.getElementById('generateSection').style.display = tabId === 'generate' ? 'block' : 'none';
    document.getElementById('searchSection').style.display = tabId === 'search' ? 'block' : 'none';
    document.getElementById('adminSection').style.display = tabId === 'admin' ? 'block' : 'none';
    document.getElementById('infoSection').style.display = tabId === 'info' ? 'block' : 'none';
    document.getElementById('results').style.display = 'none';
};

window.copyToClipboard = async function(id) {
    const text = document.getElementById(id).textContent;
    await navigator.clipboard.writeText(text);
    alert('Kopiert!');
};

function setSubmitStatus(message, isError = false) {
    const status = document.getElementById('submitStatus');
    if (!status) return;
    status.textContent = message;
    status.style.color = isError ? 'var(--error)' : 'var(--success)';
}

async function unlockPrivateKey(armoredPrivKey, passphrase) {
    let privateKey = await openpgp.readPrivateKey({ armoredKey: armoredPrivKey });

    if (!privateKey.isDecrypted()) {
        if (!passphrase) {
            throw new Error('Für diesen verschlüsselten Schlüssel ist eine Passphrase erforderlich.');
        }
        privateKey = await openpgp.decryptKey({ privateKey, passphrase });
    }

    return privateKey;
}

async function createOwnershipProof(armoredPrivKey, passphrase, challenge) {
    const privateKey = await unlockPrivateKey(armoredPrivKey, passphrase);
    const message = await openpgp.createMessage({ text: challenge });
    const signature = await openpgp.sign({
        message,
        signingKeys: privateKey,
        detached: true
    });

    return signature;
}

document.addEventListener('DOMContentLoaded', async () => {
    // Fetch configuration
    try {
        const response = await fetch('/api/config/info');
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        appConfig = await response.json();

        const fingerprint = appConfig.server_fingerprint || '';
        document.getElementById('serverKeyId').textContent = fingerprint ? fingerprint.slice(-16) : 'Nicht konfiguriert';
        document.getElementById('currentDomain').textContent = (appConfig.domains && appConfig.domains[0]) || '-';

        // Populate Info Section
        const infoServerKey = document.getElementById('infoServerKey');
        if (infoServerKey) infoServerKey.textContent = fingerprint || 'Nicht konfiguriert';

        const infoDomains = document.getElementById('infoDomains');
        if (infoDomains) infoDomains.textContent = (appConfig.domains || []).join(', ');

        const policyLink = document.getElementById('policyLink');
        if (policyLink && appConfig.domains && appConfig.domains[0]) {
            policyLink.href = `/.well-known/openpgpkey/${encodeURIComponent(appConfig.domains[0])}/hu/policy`;
        }
    } catch (err) {
        console.error('Failed to load config:', err);
    }

    // Admin URL check
    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get('admin') === 'true') {
        showTab('admin');
    }

    const generateForm = document.getElementById('generateForm');

    generateForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        setLoading(true);
        setSubmitStatus('');

        const name = document.getElementById('name').value;
        const email = document.getElementById('email').value;
        const passphrase = document.getElementById('passphrase').value;

        try {
            // 1. Generate key locally. The generated revocation certificate is
            //    encrypted to the server key before it leaves the browser.
            const { privateKey, publicKey, revocationCertificate } = await openpgp.generateKey({
                type: 'ecc',
                curve: 'ed25519',
                userIDs: [{ name, email }],
                passphrase: passphrase || undefined
            });

            const encryptedRevocationCertificate = await encryptRevocationCertificate(revocationCertificate);

            // 2. Create Ownership Proof (Sign a challenge)
            const challenge = `Registering PGP key for ${email} at ${new Date().toISOString()}`;
            const signature = await createOwnershipProof(privateKey, passphrase, challenge);

            // 3. Display keys so the user always keeps a copy
            displayResults(publicKey, privateKey);
            setSubmitStatus('Schlüssel wird übermittelt...');

            // 4. Automatic submission to API
            await submitKeyToServer(publicKey, email, signature, challenge, encryptedRevocationCertificate);
            setSubmitStatus('Schlüssel übermittelt. Das Widerrufszertifikat wurde verschlüsselt an den Server übertragen. Bitte prüfen Sie Ihre E-Mails und bestätigen Sie den Validierungslink, um den Schlüssel im WKD zu veröffentlichen.');
        } catch (err) {
            setSubmitStatus('Fehler: ' + err.message, true);
            alert('Fehler: ' + err.message);
        } finally {
            setLoading(false);
        }
    });

    document.getElementById('searchBtn').addEventListener('click', async () => {
        const query = document.getElementById('searchInput').value;
        if (query.length < 3) return alert('Bitte mindestens 3 Zeichen eingeben');

        setLoading(true);
        try {
            const response = await fetch(`/api/search?q=${encodeURIComponent(query)}`);
            if (!response.ok) {
                const errorText = await response.text();
                throw new Error(errorText || `HTTP ${response.status}`);
            }
            const results = await response.json();

            const resultsContainer = document.getElementById('searchResults');
            resultsContainer.textContent = '';

            if (!Array.isArray(results) || results.length === 0) {
                const empty = document.createElement('p');
                empty.style.textAlign = 'center';
                empty.style.color = 'var(--text-muted)';
                empty.textContent = 'Keine Ergebnisse gefunden.';
                resultsContainer.appendChild(empty);
            } else {
                results.forEach(key => {
                    const card = document.createElement('div');
                    card.className = 'key-box';
                    card.style.marginBottom = '1rem';

                    const emailDiv = document.createElement('div');
                    emailDiv.style.fontWeight = '600';
                    emailDiv.textContent = key.email;

                    const fingerprintDiv = document.createElement('div');
                    fingerprintDiv.style.fontSize = '0.75rem';
                    fingerprintDiv.style.color = 'var(--text-muted)';
                    fingerprintDiv.textContent = `Fingerprint: ${key.fingerprint}`;

                    const createdDiv = document.createElement('div');
                    createdDiv.style.fontSize = '0.75rem';
                    createdDiv.style.color = 'var(--text-muted)';
                    createdDiv.textContent = `Erstellt: ${new Date(key.keycreationtime).toLocaleDateString()}`;

                    const link = document.createElement('a');
                    link.href = `/.well-known/openpgpkey/${encodeURIComponent(key.domain)}/hu/${encodeURIComponent(key.wkdHash)}`;
                    link.download = `${key.email}.pub`;
                    link.className = 'btn';
                    link.style.marginTop = '0.5rem';
                    link.style.display = 'inline-block';
                    link.style.fontSize = '0.8rem';
                    link.style.padding = '4px 12px';
                    link.style.width = 'auto';
                    link.textContent = 'Download Public Key';

                    card.appendChild(emailDiv);
                    card.appendChild(fingerprintDiv);
                    card.appendChild(createdDiv);
                    card.appendChild(link);
                    resultsContainer.appendChild(card);
                });
            }
        } catch (err) {
            alert('Fehler bei der Suche: ' + err.message);
        } finally {
            setLoading(false);
        }
    });

    document.getElementById('revokeBtn').addEventListener('click', async () => {
        const email = document.getElementById('revokeEmail').value;
        const adminKey = document.getElementById('adminKey').value;

        if (!email || !adminKey) return alert('Bitte E-Mail und Admin-API-Key eingeben');

        setLoading(true);
        try {
            const response = await fetch('/api/admin/revoke', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'x-admin-key': adminKey
                },
                body: JSON.stringify({ email })
            });

            if (!response.ok) {
                const error = await response.text();
                throw new Error(error);
            }

            alert(`Schlüssel für ${email} wurde erfolgreich widerrufen.`);
        } catch (err) {
            alert('Widerruf fehlgeschlagen: ' + err.message);
        } finally {
            setLoading(false);
        }
    });
});

function setLoading(isLoading) {
    document.getElementById('spinner').style.display = isLoading ? 'block' : 'none';
    document.getElementById('generateBtn').disabled = isLoading;
    if (isLoading) {
        document.getElementById('results').style.display = 'none';
    }
}

function displayResults(pubKey, privKey) {
    document.getElementById('pubKeyDisplay').textContent = pubKey;
    document.getElementById('privKeyDisplay').textContent = privKey;
    document.getElementById('results').style.display = 'block';
    document.getElementById('privKeyBox').style.display = privKey ? 'block' : 'none';
}

async function encryptRevocationCertificate(revocationCertificate) {
    if (!appConfig || !appConfig.server_public_key) {
        throw new Error('Server-Verschlüsselungsschlüssel ist nicht verfügbar.');
    }

    const serverKey = await openpgp.readKey({ armoredKey: appConfig.server_public_key });
    const message = await openpgp.createMessage({ text: revocationCertificate });
    return openpgp.encrypt({
        message,
        encryptionKeys: serverKey
    });
}

async function submitKeyToServer(armoredPublicKey, email, signature, challenge, encryptedRevocationCertificate) {
    const response = await fetch('/api/key/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            publicKey: armoredPublicKey,
            email,
            signature,
            challenge,
            encryptedRevocationCertificate
        })
    });

    if (!response.ok) {
        const error = await response.text();
        throw new Error('Server-Fehler bei Registrierung: ' + error);
    }

    return response.json();
}
