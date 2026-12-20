import * as openpgp from 'openpgp';

export const ABSOLUTE_MAX_VALIDITY_DAYS = 365;
const MS_PER_DAY = 24 * 60 * 60 * 1000;
const SECONDS_PER_DAY = 24 * 60 * 60;

export function normalizeMaxValidityDays(value) {
    const days = Number(value);
    if (!Number.isFinite(days) || days < 1) return ABSOLUTE_MAX_VALIDITY_DAYS;
    return Math.min(Math.floor(days), ABSOLUTE_MAX_VALIDITY_DAYS);
}

function validateValidityDays(value, maxValidityDays) {
    const days = Number(value);
    if (!Number.isInteger(days) || days < 1 || days > maxValidityDays) {
        throw new Error(`Die Gültigkeit muss zwischen 1 und ${maxValidityDays} Tagen liegen`);
    }
    return days;
}

function requirePassphrase(passphrase, label = 'Passphrase') {
    if (typeof passphrase !== 'string' || passphrase.length < 8) {
        throw new Error(`${label} muss mindestens 8 Zeichen lang sein`);
    }
}

export function extractEmailFromUserId(userId) {
    if (typeof userId !== 'string') return '';
    const match = userId.match(/<([^<>]+)>\s*$/);
    return (match ? match[1] : userId).trim().toLowerCase();
}

export function keyHasEmail(key, email) {
    const wanted = String(email || '').trim().toLowerCase();
    if (!wanted) return false;
    return key.getUserIDs().some(userId => extractEmailFromUserId(userId) === wanted);
}

/**
 * OpenPGP.js reformatKey expects UserID objects ({ name, email, comment })
 * rather than raw user ID strings. Parsed keys keep the components on the
 * UserID packet; fall back to parsing the canonical string form.
 */
function reformatUserIds(key) {
    const users = Array.isArray(key.users) ? key.users : [];
    const objects = [];
    for (const user of users) {
        const packet = user?.userID;
        if (!packet) continue;
        if (packet.name || packet.email || packet.comment) {
            const entry = {};
            if (packet.name) entry.name = packet.name;
            if (packet.email) entry.email = packet.email;
            if (packet.comment) entry.comment = packet.comment;
            objects.push(entry);
        } else if (packet.userID) {
            objects.push(parseUserIdString(packet.userID));
        }
    }
    if (objects.length > 0) return objects;

    return key.getUserIDs().map(parseUserIdString).filter(entry => entry.name || entry.email || entry.comment);
}

function parseUserIdString(raw) {
    const value = String(raw || '').trim();
    const match = value.match(/^(.*?)\s*<([^<>]+)>\s*$/);
    if (!match) return value ? { name: value } : {};
    let name = match[1].trim();
    let comment = '';
    const commentMatch = name.match(/^(.*?)\s*\(([^()]*)\)\s*$/);
    if (commentMatch) {
        name = commentMatch[1].trim();
        comment = commentMatch[2].trim();
    }
    const entry = {};
    if (name) entry.name = name;
    if (comment) entry.comment = comment;
    if (match[2].trim()) entry.email = match[2].trim();
    return entry;
}

export function firstEmailOf(key) {
    for (const userId of key.getUserIDs()) {
        const email = extractEmailFromUserId(userId);
        if (email.includes('@')) return email;
    }
    return null;
}

export async function getKeyMetadata(key) {
    let expiration = null;
    try {
        const value = await key.getExpirationTime();
        expiration = value instanceof Date ? value : null;
    } catch {
        expiration = null;
    }
    const algorithmInfo = key.getAlgorithmInfo() || {};
    return {
        fingerprint: key.getFingerprint().toUpperCase(),
        keyId: key.getKeyID().toHex().toUpperCase(),
        userIds: key.getUserIDs(),
        algorithm: algorithmInfo.algorithm || null,
        curve: algorithmInfo.curve || null,
        bits: algorithmInfo.bits || null,
        creationTime: key.getCreationTime().toISOString(),
        expiresAt: expiration ? expiration.toISOString() : null,
        expired: expiration ? expiration.getTime() <= Date.now() : false,
        revoked: await key.isRevoked()
    };
}

export async function unlockPrivateKey(armoredPrivateKey, passphrase = '') {
    if (typeof armoredPrivateKey !== 'string' || !armoredPrivateKey.trim()) {
        throw new Error('Kein privater Schlüssel angegeben');
    }

    let privateKey;
    try {
        privateKey = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey.trim() });
    } catch {
        throw new Error('Der eingegebene private Schlüssel ist ungültig');
    }
    if (!privateKey.isPrivate()) {
        throw new Error('Es muss ein privater Schlüssel importiert werden');
    }

    if (!privateKey.isDecrypted()) {
        if (!passphrase) {
            throw new Error('Für diesen verschlüsselten Schlüssel wird eine Passphrase benötigt');
        }
        try {
            privateKey = await openpgp.decryptKey({ privateKey, passphrase });
        } catch {
            throw new Error('Passphrase konnte nicht entschlüsselt werden');
        }
    }

    return privateKey;
}

export async function readPublicKey(armoredPublicKey) {
    if (typeof armoredPublicKey !== 'string' || !armoredPublicKey.trim()) {
        throw new Error('Kein öffentlicher Schlüssel angegeben');
    }
    let key;
    try {
        key = await openpgp.readKey({ armoredKey: armoredPublicKey.trim() });
    } catch {
        throw new Error('Der öffentliche Schlüssel ist ungültig');
    }
    if (key.isPrivate()) {
        throw new Error('Es wurde ein privater Schlüssel statt eines öffentlichen Schlüssels übergeben');
    }
    return key;
}

/**
 * Generates a new key locally. The passphrase is mandatory and the key
 * expiration is capped by the server policy (at most 365 days).
 */
export async function generateUserKey({
    name,
    email,
    passphrase,
    validityDays,
    maxValidityDays = ABSOLUTE_MAX_VALIDITY_DAYS
}) {
    if (typeof name !== 'string' || !name.trim()) throw new Error('Name ist erforderlich');
    if (typeof email !== 'string' || !/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(email.trim())) {
        throw new Error('Gültige E-Mail-Adresse ist erforderlich');
    }
    requirePassphrase(passphrase);

    const maxDays = normalizeMaxValidityDays(maxValidityDays);
    const days = validateValidityDays(validityDays ?? maxDays, maxDays);

    let generated;
    try {
        generated = await openpgp.generateKey({
            type: 'ecc',
            curve: 'ed25519',
            userIDs: [{ name: name.trim(), email: email.trim() }],
            passphrase,
            keyExpirationTime: days * SECONDS_PER_DAY,
            format: 'armored'
        });
    } catch (err) {
        throw new Error(`Schlüssel konnte nicht erzeugt werden: ${err.message}`);
    }

    const parsed = await readPublicKey(generated.publicKey);
    const metadata = await getKeyMetadata(parsed);

    return {
        name: name.trim(),
        email: email.trim(),
        privateKey: generated.privateKey,
        publicKey: generated.publicKey,
        revocationCertificate: generated.revocationCertificate,
        ...metadata
    };
}

/**
 * Imports an existing private key. The fingerprint and creation time stay
 * unchanged. If the expiration date is missing, expired or longer than the
 * allowed maximum, it is normalized once to a policy-compliant expiration.
 * The imported key is re-encrypted with the new local passphrase.
 */
export async function importUserKey({
    armoredPrivateKey,
    currentPassphrase = '',
    newPassphrase,
    email,
    maxValidityDays = ABSOLUTE_MAX_VALIDITY_DAYS
}) {
    requirePassphrase(newPassphrase, 'Neue lokale Passphrase');
    const maxDays = normalizeMaxValidityDays(maxValidityDays);

    const privateKey = await unlockPrivateKey(armoredPrivateKey, currentPassphrase);
    const before = await getKeyMetadata(privateKey);

    if (email !== undefined && email !== null && String(email).trim()) {
        if (!keyHasEmail(privateKey, email)) {
            throw new Error('Die E-Mail-Adresse kommt in keinem UserID des Schlüssels vor');
        }
    }
    const chosenEmail = (email && String(email).trim())
        ? String(email).trim()
        : (firstEmailOf(privateKey) || (before.userIds[0] ? extractEmailFromUserId(before.userIds[0]) : null));
    if (!chosenEmail) {
        throw new Error('Für den Schlüssel konnte keine E-Mail-Adresse ermittelt werden');
    }

    const now = Date.now();
    const creationMs = new Date(before.creationTime).getTime();
    const oldExpirationMs = before.expiresAt ? new Date(before.expiresAt).getTime() : null;
    const maxExpirationMs = now + maxDays * MS_PER_DAY;
    const needsNormalization = !oldExpirationMs || oldExpirationMs <= now || oldExpirationMs > maxExpirationMs;
    const targetExpirationMs = needsNormalization ? maxExpirationMs : oldExpirationMs;
    const keyExpirationTime = Math.floor((targetExpirationMs - creationMs) / 1000);
    if (keyExpirationTime < 1) {
        throw new Error('Ablaufdatum liegt vor der Erstellungszeit des Schlüssels');
    }

    let reformatted;
    try {
        reformatted = await openpgp.reformatKey({
            privateKey,
            userIDs: reformatUserIds(privateKey),
            passphrase: newPassphrase,
            keyExpirationTime,
            date: new Date(before.creationTime),
            format: 'armored'
        });
    } catch (err) {
        throw new Error(`Schlüssel konnte nicht normalisiert werden: ${err.message}`);
    }

    const parsedPublic = await readPublicKey(reformatted.publicKey);
    const after = await getKeyMetadata(parsedPublic);
    if (after.fingerprint !== before.fingerprint) {
        throw new Error('Normalisierung hat den Fingerprint verändert');
    }
    if (after.creationTime !== before.creationTime) {
        throw new Error('Normalisierung hat die Erstellungszeit verändert');
    }

    return {
        email: chosenEmail,
        privateKey: reformatted.privateKey,
        publicKey: reformatted.publicKey,
        revocationCertificate: reformatted.revocationCertificate,
        normalized: needsNormalization,
        previousExpiresAt: before.expiresAt,
        ...after
    };
}

/**
 * Extends the expiration date of an existing key. Fingerprint, creation time
 * and key material remain identical. The new expiration is computed from now
 * and must be later than the current expiration and within the policy cap.
 */
export async function renewUserKey({
    armoredPrivateKey,
    passphrase,
    validityDays,
    maxValidityDays = ABSOLUTE_MAX_VALIDITY_DAYS
}) {
    if (typeof passphrase !== 'string' || !passphrase) {
        throw new Error('Passphrase ist erforderlich');
    }
    const maxDays = normalizeMaxValidityDays(maxValidityDays);
    const days = validateValidityDays(validityDays ?? maxDays, maxDays);

    const privateKey = await unlockPrivateKey(armoredPrivateKey, passphrase);
    const before = await getKeyMetadata(privateKey);
    if (before.revoked) {
        throw new Error('Widerrufene Schlüssel können nicht verlängert werden');
    }
    if (!before.expiresAt) {
        throw new Error('Der Schlüssel hat kein bestehendes Ablaufdatum und kann nicht verlängert werden');
    }

    const now = Date.now();
    const oldExpirationMs = new Date(before.expiresAt).getTime();
    const targetExpirationMs = now + days * MS_PER_DAY;
    if (targetExpirationMs <= oldExpirationMs) {
        throw new Error('Das neue Ablaufdatum muss später als das bisherige sein');
    }
    if (targetExpirationMs <= now) {
        throw new Error('Das neue Ablaufdatum muss in der Zukunft liegen');
    }

    const creationMs = new Date(before.creationTime).getTime();
    const keyExpirationTime = Math.floor((targetExpirationMs - creationMs) / 1000);
    if (keyExpirationTime < 1) {
        throw new Error('Ungültiges Ablaufdatum');
    }

    let reformatted;
    try {
        reformatted = await openpgp.reformatKey({
            privateKey,
            userIDs: reformatUserIds(privateKey),
            passphrase,
            keyExpirationTime,
            date: new Date(before.creationTime),
            format: 'armored'
        });
    } catch (err) {
        throw new Error(`Ablaufdatum konnte nicht verlängert werden: ${err.message}`);
    }

    const parsedPublic = await readPublicKey(reformatted.publicKey);
    const after = await getKeyMetadata(parsedPublic);
    if (after.fingerprint !== before.fingerprint) {
        throw new Error('Verlängerung hat den Fingerprint verändert');
    }
    if (after.creationTime !== before.creationTime) {
        throw new Error('Verlängerung hat die Erstellungszeit verändert');
    }
    if (!after.expiresAt || new Date(after.expiresAt).getTime() <= oldExpirationMs) {
        throw new Error('Ablaufdatum wurde nicht verlängert');
    }

    return {
        privateKey: reformatted.privateKey,
        publicKey: reformatted.publicKey,
        revocationCertificate: reformatted.revocationCertificate,
        previousExpiresAt: before.expiresAt,
        ...after
    };
}

export async function createOwnershipProof({ armoredPrivateKey, passphrase = '', challenge }) {
    if (typeof challenge !== 'string' || !challenge.trim()) {
        throw new Error('Challenge ist erforderlich');
    }
    const privateKey = await unlockPrivateKey(armoredPrivateKey, passphrase);
    const message = await openpgp.createMessage({ text: challenge });
    return openpgp.sign({ message, signingKeys: privateKey, detached: true });
}

export async function encryptRevocationCertificate(revocationCertificate, serverPublicKeyArmored) {
    if (typeof revocationCertificate !== 'string' || !revocationCertificate.trim()) {
        throw new Error('Widerrufszertifikat fehlt');
    }
    const serverKey = await readPublicKey(serverPublicKeyArmored);
    try {
        await serverKey.getEncryptionKey();
    } catch {
        throw new Error('Der Server-Schlüssel besitzt keinen nutzbaren Verschlüsselungsschlüssel');
    }

    const message = await openpgp.createMessage({ text: revocationCertificate });
    try {
        return await openpgp.encrypt({ message, encryptionKeys: serverKey });
    } catch (err) {
        throw new Error(`Widerrufszertifikat konnte nicht verschlüsselt werden: ${err.message}`);
    }
}
