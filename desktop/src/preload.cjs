const { contextBridge, ipcRenderer } = require('electron');

function invoke(channel) {
    return (payload) => ipcRenderer.invoke(channel, payload);
}

contextBridge.exposeInMainWorld('yawksDesktop', {
    getState: invoke('app:get-state'),
    copyText: invoke('clipboard:write'),
    testServer: invoke('server:test'),
    saveServer: invoke('server:save'),
    generateKey: invoke('key:generate'),
    importKey: invoke('key:import'),
    submitKey: invoke('key:submit'),
    renewKey: invoke('key:renew'),
    revokeKey: invoke('key:revoke'),
    requestEmailRevocation: invoke('key:revoke-request'),
    refreshKey: invoke('key:refresh'),
    exportKey: invoke('key:export')
});
