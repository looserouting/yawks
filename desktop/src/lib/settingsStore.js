import fs from 'node:fs';
import path from 'node:path';

export class SettingsStore {
    constructor(filePath) {
        this.filePath = filePath;
        this.settings = null;
    }

    load() {
        if (this.settings) return this.settings;
        try {
            const raw = fs.readFileSync(this.filePath, 'utf8');
            const parsed = JSON.parse(raw);
            this.settings = parsed && typeof parsed === 'object' ? parsed : {};
        } catch {
            this.settings = {};
        }
        return this.settings;
    }

    save() {
        this.load();
        const directory = path.dirname(this.filePath);
        fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
        const tempPath = `${this.filePath}.${process.pid}.tmp`;
        fs.writeFileSync(tempPath, JSON.stringify(this.settings, null, 2), { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tempPath, this.filePath);
        try {
            fs.chmodSync(this.filePath, 0o600);
        } catch {
            // chmod may be unsupported on some filesystems
        }
    }

    getServerUrl() {
        const value = this.load().serverUrl;
        return typeof value === 'string' && value ? value : null;
    }

    getServerInfo() {
        const value = this.load().serverInfo;
        return value && typeof value === 'object' ? value : null;
    }

    setServerUrl(serverUrl) {
        this.load();
        this.settings.serverUrl = String(serverUrl);
        this.settings.serverInfo = null;
        this.save();
    }

    setServerConnection(serverUrl, serverInfo) {
        this.load();
        this.settings.serverUrl = String(serverUrl);
        this.settings.serverInfo = serverInfo && typeof serverInfo === 'object' ? serverInfo : null;
        this.save();
    }
}
