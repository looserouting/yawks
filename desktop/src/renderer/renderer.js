(function () {
    'use strict';

    const state = {
        serverUrl: null,
        serverInfo: null,
        keys: [],
        platform: null,
        encryptionBackend: null
    };

    let dialogAction = null;

    const $ = (id) => document.getElementById(id);

    function el(tag, options = {}, children = []) {
        const node = document.createElement(tag);
        if (options.className) node.className = options.className;
        if (options.text !== undefined) node.textContent = String(options.text);
        if (options.attrs) {
            for (const [name, value] of Object.entries(options.attrs)) {
                if (value !== undefined && value !== null && value !== false) {
                    node.setAttribute(name, value === true ? '' : String(value));
                }
            }
        }
        if (options.on) {
            for (const [event, handler] of Object.entries(options.on)) {
                node.addEventListener(event, handler);
            }
        }
        const list = Array.isArray(children) ? children : [children];
        for (const child of list) {
            if (child === null || child === undefined) continue;
            node.appendChild(typeof child === 'string' || typeof child === 'number'
                ? document.createTextNode(String(child))
                : child);
        }
        return node;
    }

    function clear(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function setStatus(id, message, kind = '') {
        const node = $(id);
        if (!node) return;
        node.textContent = message || '';
        node.className = `status${kind ? ` ${kind}` : ''}`;
    }

    function bridge() {
        const api = window.yawksDesktop;
        if (!api || typeof api !== 'object') {
            throw new Error('Desktop-Schnittstelle ist nicht verfügbar');
        }
        return api;
    }

    async function invoke(method, payload) {
        const api = bridge();
        if (typeof api[method] !== 'function') {
            throw new Error(`Desktop-Funktion ${method} ist nicht verfügbar`);
        }
        const response = await api[method](payload);
        if (!response || typeof response !== 'object') {
            throw new Error('Ungültige Antwort der Desktop-App');
        }
        if (!response.ok) {
            throw new Error(response.error || 'Unbekannter Fehler');
        }
        return response.data;
    }

    function formatDate(value, withTime = false) {
        if (!value) return '–';
        const date = new Date(value);
        if (Number.isNaN(date.getTime())) return '–';
        try {
            return new Intl.DateTimeFormat('de-DE', withTime
                ? { dateStyle: 'medium', timeStyle: 'short' }
                : { dateStyle: 'medium' }).format(date);
        } catch {
            return date.toISOString();
        }
    }

    function groupFingerprint(fingerprint) {
        return String(fingerprint || '').toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');
    }

    function userIdsOf(record) {
        if (Array.isArray(record.userIds) && record.userIds.length) return record.userIds;
        if (record.name || record.email) return [record.name ? `${record.name} <${record.email}>` : record.email];
        return [];
    }

    function keyTitle(record) {
        if (record.name && record.name !== record.email) return record.name;
        const ids = userIdsOf(record);
        if (ids.length) {
            const value = String(ids[0]);
            const match = value.match(/^(.*?)\s*<[^<>]+>\s*$/);
            return (match && match[1].trim()) || value;
        }
        return record.email || 'Schlüssel';
    }

    function isKeyExpired(record) {
        return Boolean(record.expired) || (record.expiresAt ? new Date(record.expiresAt).getTime() <= Date.now() : false);
    }

    function statusBadges(record) {
        const badges = [];
        if (record.status === 'revoked') {
            badges.push(el('span', { className: 'badge badge-danger', text: 'Widerrufen' }));
        } else if (isKeyExpired(record)) {
            badges.push(el('span', { className: 'badge badge-warning', text: 'Abgelaufen' }));
        } else if (record.status === 'published') {
            badges.push(el('span', { className: 'badge badge-success', text: 'Veröffentlicht' }));
        } else if (record.status === 'pending') {
            badges.push(el('span', { className: 'badge badge-warning', text: 'E-Mail ausstehend' }));
        } else {
            badges.push(el('span', { className: 'badge badge-neutral', text: 'Nur lokal' }));
        }
        if (record.status === 'published' && !isKeyExpired(record)) {
            badges.push(el('span', { className: 'badge badge-neutral', text: 'Aktiv' }));
        }
        return el('div', { className: 'badge-row' }, badges);
    }

    function metaRow(label, value, full = false) {
        return el('div', { className: full ? 'full' : '' }, [
            el('dt', { text: label }),
            el('dd', {}, value)
        ]);
    }

    function renderServerInfo() {
        const container = $('serverInfo');
        const info = state.serverInfo;
        if (!info) {
            container.hidden = true;
            return;
        }
        container.hidden = false;
        $('serverFingerprint').textContent = info.server_fingerprint
            ? groupFingerprint(info.server_fingerprint)
            : 'Nicht verfügbar';
        $('serverDomains').textContent = Array.isArray(info.domains) && info.domains.length
            ? info.domains.join(', ')
            : '–';
        $('serverMaxDays').textContent = `${info.max_key_validity_days || 365} Tage`;

        const maxDays = Number(info.max_key_validity_days) || 365;
        const validity = $('genValidity');
        if (validity) {
            validity.max = String(maxDays);
            if (Number(validity.value) > maxDays || !validity.value) {
                validity.value = String(maxDays);
            }
        }
    }

    async function copyText(text, label = 'Inhalt') {
        try {
            if (!text) throw new Error('Nichts zu kopieren');
            await invoke('copyText', { text });
            setStatus('appStatus', `${label} in die Zwischenablage kopiert.`, 'success');
        } catch (err) {
            setStatus('appStatus', `Kopieren fehlgeschlagen: ${err.message}`, 'error');
        }
    }

    function publicKeyBlock(record) {
        if (!record.publicKey) return null;
        return el('details', { className: 'public-key-details' }, [
            el('summary', { text: 'Öffentlichen Schlüssel anzeigen' }),
            el('pre', {}, [el('code', { text: record.publicKey })]),
            el('div', { className: 'button-row' }, [
                el('button', {
                    type: 'button',
                    className: 'btn btn-small btn-ghost',
                    text: 'Public Key kopieren',
                    on: { click: () => copyText(record.publicKey, 'Public Key') }
                })
            ])
        ]);
    }

    function renderKeys() {
        const container = $('keysList');
        clear(container);

        if (!state.keys.length) {
            container.appendChild(el('p', {
                className: 'empty-state',
                text: 'Noch keine Schlüssel gespeichert. Erzeugen Sie einen neuen Schlüssel oder importieren Sie einen bestehenden.'
            }));
            return;
        }

        for (const record of state.keys) {
            const identifiers = userIdsOf(record);
            const actions = [];

            if (record.status === 'local' || record.status === 'pending') {
                actions.push(el('button', {
                    type: 'button',
                    className: 'btn btn-primary btn-small',
                    text: 'Einreichen',
                    on: { click: () => openSubmitDialog(record) }
                }));
            }
            if (record.status === 'published') {
                actions.push(el('button', {
                    type: 'button',
                    className: 'btn btn-primary btn-small',
                    text: 'Ablaufdatum verlängern',
                    on: { click: () => openRenewDialog(record) }
                }));
                actions.push(el('button', {
                    type: 'button',
                    className: 'btn btn-danger btn-small',
                    text: 'Sofort widerrufen',
                    on: { click: () => openRevokeDialog(record) }
                }));
            }
            if (record.status === 'pending' || record.status === 'published') {
                actions.push(el('button', {
                    type: 'button',
                    className: 'btn btn-ghost btn-small',
                    text: 'Status prüfen',
                    on: { click: () => runRefresh(record) }
                }));
            }
            actions.push(el('button', {
                type: 'button',
                className: 'btn btn-ghost btn-small',
                text: 'Backup exportieren',
                on: { click: () => runExport(record) }
            }));

            const card = el('article', { className: 'key-card' }, [
                el('div', { className: 'key-head' }, [
                    el('div', {}, [
                        el('h3', { text: keyTitle(record) }),
                        el('p', { className: 'key-email', text: record.email || '' })
                    ]),
                    statusBadges(record)
                ]),
                el('dl', { className: 'key-meta' }, [
                    metaRow('Fingerprint', el('code', { className: 'fingerprint', text: groupFingerprint(record.fingerprint) }), true),
                    metaRow('Key-ID', el('code', { text: String(record.keyId || '').toUpperCase() })),
                    metaRow('Erstellt', formatDate(record.creationTime)),
                    metaRow('Läuft ab', record.expiresAt
                        ? `${formatDate(record.expiresAt)}${isKeyExpired(record) ? ' (abgelaufen)' : ''}`
                        : 'Kein Ablaufdatum'),
                    metaRow('Status', record.status === 'revoked'
                        ? `Widerrufen${record.revokedAt ? ` am ${formatDate(record.revokedAt, true)}` : ''}`
                        : record.status === 'pending'
                            ? 'Warten auf E-Mail-Bestätigung'
                            : record.status === 'published'
                                ? 'Veröffentlicht'
                                : 'Nur lokal gespeichert'),
                    ...(identifiers.length
                        ? [metaRow('User-IDs', el('ul', { className: 'plain-list' }, identifiers.map(id => el('li', { text: id }))), true)]
                        : [])
                ]),
                record.lastError
                    ? el('p', { className: 'key-error', text: `Letzter Fehler: ${record.lastError}` })
                    : null,
                publicKeyBlock(record),
                el('div', { className: 'card-actions' }, actions)
            ]);
            container.appendChild(card);
        }
    }

    function renderState() {
        $('serverUrl').value = state.serverUrl || '';
        renderServerInfo();
        renderKeys();
        const pill = $('storagePill');
        if (state.encryptionBackend) {
            pill.title = `Verschlüsselung: ${state.encryptionBackend}`;
            pill.textContent = /safeStorage/i.test(state.encryptionBackend)
                ? 'Speicher: OS-Tresor'
                : 'Speicher: AES-256-GCM';
        }
    }

    async function refreshState() {
        const data = await invoke('getState');
        state.serverUrl = data.serverUrl || null;
        state.serverInfo = data.serverInfo || null;
        state.keys = Array.isArray(data.keys) ? data.keys : [];
        state.platform = data.platform || null;
        state.encryptionBackend = data.encryptionBackend || null;
        renderState();
        return data;
    }

    function openDialog({ title, message, fields = [], submitLabel = 'Bestätigen', danger = false, onSubmit }) {
        const dialog = $('actionDialog');
        $('dialogTitle').textContent = title;
        $('dialogMessage').textContent = message || '';
        $('dialogError').textContent = '';
        $('dialogSubmit').textContent = submitLabel;
        $('dialogSubmit').className = `btn ${danger ? 'btn-danger' : 'btn-primary'}`;
        $('dialogSubmit').disabled = false;
        $('dialogCancel').disabled = false;

        const fieldContainer = $('dialogFields');
        clear(fieldContainer);
        for (const field of fields) {
            const id = `dialogField_${field.name}`;
            const input = el(field.multiline ? 'textarea' : 'input', {
                attrs: {
                    id,
                    name: field.name,
                    type: field.multiline ? undefined : (field.type || 'text'),
                    required: field.required !== false,
                    minlength: field.minLength,
                    maxlength: field.maxLength,
                    min: field.min,
                    max: field.max,
                    step: field.step,
                    placeholder: field.placeholder,
                    autocomplete: field.autocomplete || 'off',
                    spellcheck: field.spellcheck === true ? 'true' : 'false',
                    rows: field.multiline ? 5 : undefined
                }
            });
            if (field.value !== undefined && field.value !== null) input.value = String(field.value);
            const label = el('label', { attrs: { for: id } }, [
                el('span', { text: field.label }),
                input
            ]);
            fieldContainer.appendChild(label);
        }

        dialogAction = onSubmit;
        dialog.showModal();
        const first = fieldContainer.querySelector('input,textarea');
        if (first) first.focus();
    }

    function closeDialog() {
        const dialog = $('actionDialog');
        if (dialog.open) dialog.close();
        dialogAction = null;
    }

    function openSubmitDialog(record) {
        openDialog({
            title: 'Schlüssel erneut einreichen',
            message: `Der öffentliche Schlüssel für ${record.email} wird erneut an den Server gesendet. Das Widerrufszertifikat wird mit dem Server-Schlüssel verschlüsselt.`,
            fields: [{
                name: 'passphrase',
                label: 'Lokale Passphrase',
                type: 'password',
                required: true,
                autocomplete: 'current-password'
            }],
            submitLabel: 'Einreichen',
            onSubmit: async (values) => {
                const data = await invoke('submitKey', { id: record.id, passphrase: values.passphrase });
                setStatus('appStatus', data.message || 'Schlüssel eingereicht.', 'success');
                await refreshState();
            }
        });
    }

    function openRenewDialog(record) {
        const maxDays = Number(state.serverInfo?.max_key_validity_days) || 365;
        openDialog({
            title: 'Ablaufdatum verlängern',
            message: `Fingerprint und Erstellungszeit bleiben unverändert. Bisheriger Ablauf: ${formatDate(record.expiresAt)}. Die neue Gültigkeit darf höchstens ${maxDays} Tage ab jetzt betragen.`,
            fields: [
                {
                    name: 'validityDays',
                    label: `Neue Gültigkeit in Tagen (1–${maxDays})`,
                    type: 'number',
                    required: true,
                    min: 1,
                    max: maxDays,
                    step: 1,
                    value: maxDays
                },
                {
                    name: 'passphrase',
                    label: 'Lokale Passphrase',
                    type: 'password',
                    required: true,
                    autocomplete: 'current-password'
                }
            ],
            submitLabel: 'Verlängern',
            onSubmit: async (values) => {
                const days = Number(values.validityDays);
                if (!Number.isInteger(days) || days < 1 || days > maxDays) {
                    throw new Error(`Bitte eine ganze Zahl zwischen 1 und ${maxDays} angeben`);
                }
                const data = await invoke('renewKey', {
                    id: record.id,
                    passphrase: values.passphrase,
                    validityDays: days
                });
                setStatus('appStatus', data.message || 'Ablaufdatum verlängert.', 'success');
                await refreshState();
            }
        });
    }

    function openRevokeDialog(record) {
        openDialog({
            title: 'Schlüssel sofort widerrufen',
            message: `Der Schlüssel ${record.email} (${groupFingerprint(record.fingerprint)}) wird mit dem lokal gespeicherten Widerrufszertifikat unwiderruflich widerrufen. Widerrufene Schlüssel bleiben über WKD abrufbar, erscheinen aber nicht mehr in der Suche.`,
            fields: [],
            submitLabel: 'Endgültig widerrufen',
            danger: true,
            onSubmit: async () => {
                const data = await invoke('revokeKey', { id: record.id });
                setStatus('appStatus', data.message || 'Schlüssel widerrufen.', 'success');
                await refreshState();
            }
        });
    }

    async function runRefresh(record) {
        try {
            setStatus('appStatus', 'Status wird geprüft …');
            const data = await invoke('refreshKey', { id: record.id });
            await refreshState();
            setStatus('appStatus', data.message || 'Status aktualisiert.', data.found ? 'success' : 'warning');
        } catch (err) {
            setStatus('appStatus', `Statusprüfung fehlgeschlagen: ${err.message}`, 'error');
        }
    }

    async function runExport(record) {
        try {
            const data = await invoke('exportKey', { id: record.id });
            if (data.saved) {
                setStatus('appStatus', `Backup gespeichert: ${data.filePath}`, 'success');
            } else {
                setStatus('appStatus', 'Backup abgebrochen.');
            }
        } catch (err) {
            setStatus('appStatus', `Export fehlgeschlagen: ${err.message}`, 'error');
        }
    }

    function validatePassphrasePair(firstId, secondId, label) {
        const first = $(firstId).value;
        const second = $(secondId).value;
        if (first.length < 8) throw new Error(`${label} muss mindestens 8 Zeichen lang sein`);
        if (first !== second) throw new Error(`${label} stimmt nicht mit der Wiederholung überein`);
        return first;
    }

    function toggleForm(showId) {
        const generateForm = $('generateForm');
        const importForm = $('importForm');
        generateForm.hidden = showId !== 'generateForm';
        importForm.hidden = showId !== 'importForm';
    }

    async function onServerSubmit(event) {
        event.preventDefault();
        const button = $('saveServerBtn');
        button.disabled = true;
        setStatus('appStatus', 'Server wird geprüft …');
        try {
            const url = $('serverUrl').value;
            const data = await invoke('saveServer', { url });
            state.serverUrl = data.serverUrl;
            state.serverInfo = data.info;
            renderServerInfo();
            setStatus(
                'appStatus',
                `Server gespeichert. Server-Fingerprint: ${groupFingerprint(data.info.server_fingerprint || '')}`,
                'success'
            );
        } catch (err) {
            setStatus('appStatus', `Server konnte nicht gespeichert werden: ${err.message}`, 'error');
        } finally {
            button.disabled = false;
        }
    }

    async function onGenerateSubmit(event) {
        event.preventDefault();
        const button = $('generateBtn');
        button.disabled = true;
        setStatus('appStatus', 'Schlüssel wird lokal erzeugt und eingereicht …');
        try {
            const passphrase = validatePassphrasePair('genPassphrase', 'genPassphrase2', 'Passphrase');
            const maxDays = Number(state.serverInfo?.max_key_validity_days) || 365;
            const validityDays = Number($('genValidity').value);
            if (!Number.isInteger(validityDays) || validityDays < 1 || validityDays > maxDays) {
                throw new Error(`Gültigkeit muss zwischen 1 und ${maxDays} Tagen liegen`);
            }
            const data = await invoke('generateKey', {
                name: $('genName').value,
                email: $('genEmail').value,
                passphrase,
                validityDays
            });
            $('generateForm').reset();
            $('genValidity').max = String(maxDays);
            $('genValidity').value = String(maxDays);
            toggleForm(null);
            await refreshState();
            if (data.submitted) {
                setStatus('appStatus', data.message || 'Schlüssel erzeugt und eingereicht.', 'success');
            } else {
                setStatus('appStatus', data.error || 'Schlüssel lokal gespeichert.', 'warning');
            }
        } catch (err) {
            setStatus('appStatus', `Schlüssel konnte nicht erzeugt werden: ${err.message}`, 'error');
        } finally {
            button.disabled = false;
        }
    }

    async function onImportSubmit(event) {
        event.preventDefault();
        const button = $('importBtn');
        button.disabled = true;
        setStatus('appStatus', 'Schlüssel wird importiert und eingereicht …');
        try {
            const newPassphrase = validatePassphrasePair('impNewPassphrase', 'impNewPassphrase2', 'Neue Passphrase');
            const data = await invoke('importKey', {
                armoredPrivateKey: $('impPrivateKey').value,
                currentPassphrase: $('impCurrentPassphrase').value,
                newPassphrase,
                email: $('impEmail').value.trim() || undefined
            });
            $('importForm').reset();
            toggleForm(null);
            await refreshState();
            if (data.submitted) {
                setStatus('appStatus', data.message || 'Schlüssel importiert.', data.normalized ? 'warning' : 'success');
            } else {
                setStatus('appStatus', data.error || 'Schlüssel lokal gespeichert.', 'warning');
            }
        } catch (err) {
            setStatus('appStatus', `Import fehlgeschlagen: ${err.message}`, 'error');
        } finally {
            button.disabled = false;
        }
    }

    async function onEmailRevokeSubmit(event) {
        event.preventDefault();
        const button = $('emailRevokeBtn');
        button.disabled = true;
        setStatus('emailRevokeStatus', 'Anfrage wird übermittelt …');
        try {
            const data = await invoke('requestEmailRevocation', {
                email: $('emailRevokeEmail').value.trim()
            });
            $('emailRevokeEmail').value = '';
            setStatus('emailRevokeStatus', data.message || 'Wenn ein Schlüssel existiert, wurde eine E-Mail gesendet.', 'success');
        } catch (err) {
            setStatus('emailRevokeStatus', `Anfrage fehlgeschlagen: ${err.message}`, 'error');
        } finally {
            button.disabled = false;
        }
    }

    async function init() {
        $('serverForm').addEventListener('submit', onServerSubmit);
        $('generateForm').addEventListener('submit', onGenerateSubmit);
        $('importForm').addEventListener('submit', onImportSubmit);
        $('emailRevokeForm').addEventListener('submit', onEmailRevokeSubmit);

        $('toggleGenerateBtn').addEventListener('click', () => {
            toggleForm('generateForm');
            if (!$('generateForm').hidden) $('genName').focus();
        });
        $('toggleImportBtn').addEventListener('click', () => {
            toggleForm('importForm');
            if (!$('importForm').hidden) $('impPrivateKey').focus();
        });
        $('cancelGenerateBtn').addEventListener('click', () => {
            $('generateForm').reset();
            toggleForm(null);
        });
        $('cancelImportBtn').addEventListener('click', () => {
            $('importForm').reset();
            toggleForm(null);
        });

        $('dialogCancel').addEventListener('click', closeDialog);
        $('actionDialog').addEventListener('close', () => {
            dialogAction = null;
        });
        $('actionForm').addEventListener('submit', async (event) => {
            event.preventDefault();
            if (!dialogAction) return;
            const submitButton = $('dialogSubmit');
            const cancelButton = $('dialogCancel');
            submitButton.disabled = true;
            cancelButton.disabled = true;
            $('dialogError').textContent = '';
            try {
                const values = {};
                for (const input of $('dialogFields').querySelectorAll('input,textarea')) {
                    values[input.name] = input.value;
                }
                await dialogAction(values);
                closeDialog();
            } catch (err) {
                $('dialogError').textContent = err.message || 'Aktion fehlgeschlagen';
                submitButton.disabled = false;
                cancelButton.disabled = false;
            }
        });

        try {
            await refreshState();
            setStatus('appStatus', state.serverUrl
                ? 'Server verbunden. Private Schlüssel bleiben lokal.'
                : 'Bitte zuerst eine Server-URL konfigurieren.');
        } catch (err) {
            setStatus('appStatus', `App-Zustand konnte nicht geladen werden: ${err.message}`, 'error');
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
