import { MAX_WORKSPACE_BYTES, workspaceName } from './workspace-format.js';

const MAX_WORKSPACES = 32;
const MAX_STORED_BYTES = 512 * 1024 * 1024;
let connection;

function openDatabase() {
    if (!connection) {
        connection = new Promise((resolve, reject) => {
            if (!globalThis.indexedDB) { reject(new Error('Browser workspace storage is unavailable.')); return; }
            const request = indexedDB.open('binarylab-workspaces', 1);
            let blocked = false;
            request.onupgradeneeded = () => {
                request.result.createObjectStore('sessions', { keyPath: 'id' });
                request.result.createObjectStore('snapshots');
            };
            request.onblocked = () => { blocked = true; reject(new Error('Close other BinaryLab tabs to open workspace storage.')); };
            request.onerror = () => reject(request.error);
            request.onsuccess = () => {
                const db = request.result;
                if (blocked) { db.close(); return; }
                db.onversionchange = () => { db.close(); connection = null; };
                db.onclose = () => { connection = null; };
                resolve(db);
            };
        }).catch(error => { connection = null; throw error; });
    }
    return connection;
}

function result(request) {
    return new Promise((resolve, reject) => {
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}

async function transaction(mode, operation) {
    const db = await openDatabase();
    const tx = db.transaction(['sessions', 'snapshots'], mode);
    const done = new Promise((resolve, reject) => {
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error ?? new Error('Workspace storage transaction was aborted.'));
    });
    done.catch(() => {});
    try {
        const value = await operation(tx.objectStore('sessions'), tx.objectStore('snapshots'));
        await done;
        return value;
    } catch (error) {
        try { tx.abort(); } catch { /* The transaction may already have aborted. */ }
        await done.catch(() => {});
        if (error?.name === 'QuotaExceededError' || tx.error?.name === 'QuotaExceededError') {
            throw new Error('Browser storage is full. Delete an unused workspace or export a portable copy.');
        }
        throw error;
    }
}

function match(entry, expected) {
    if (!entry || entry.version !== expected.version) throw new Error('This saved workspace changed in another tab. Refresh the list and try again.');
    return entry;
}

export function listWorkspaces() {
    return transaction('readonly', async sessions => {
        const entries = await result(sessions.getAll());
        return { entries: entries.sort((a, b) => b.updated - a.updated || a.name.localeCompare(b.name)),
            bytes: entries.reduce((sum, item) => sum + item.size, 0), maxBytes: MAX_STORED_BYTES, maxCount: MAX_WORKSPACES };
    });
}

export function saveWorkspace({ name, primary, comparison, blob, expected }) {
    name = workspaceName(name);
    if (!(blob instanceof Blob) || blob.size > MAX_WORKSPACE_BYTES) throw new Error('Invalid workspace snapshot.');
    return transaction('readwrite', async (sessions, snapshots) => {
        const entries = await result(sessions.getAll());
        const old = expected ? match(entries.find(entry => entry.id === expected.id), expected) : null;
        if (!old && entries.length >= MAX_WORKSPACES) throw new Error('The saved workspace limit has been reached. Delete an unused workspace.');
        const total = entries.reduce((sum, entry) => sum + entry.size, 0) - (old?.size ?? 0) + blob.size;
        if (total > MAX_STORED_BYTES) throw new Error('Saved workspaces are limited to 512 MiB. Delete an unused workspace or export a portable copy.');
        const entry = { id: old?.id ?? crypto.randomUUID(), version: crypto.randomUUID(), name, primary, comparison,
            size: blob.size, created: old?.created ?? Date.now(), updated: Date.now() };
        await Promise.all([result(sessions.put(entry)), result(snapshots.put(blob, entry.id))]);
        return entry;
    });
}

export function readWorkspace(expected) {
    return transaction('readonly', async (sessions, snapshots) => {
        const entry = match(await result(sessions.get(expected.id)), expected);
        const blob = await result(snapshots.get(entry.id));
        if (!(blob instanceof Blob) || blob.size !== entry.size) throw new Error('The saved workspace snapshot is missing or damaged.');
        return { entry, blob };
    });
}

export function deleteWorkspace(expected) {
    return transaction('readwrite', async (sessions, snapshots) => {
        const entry = match(await result(sessions.get(expected.id)), expected);
        await Promise.all([result(sessions.delete(entry.id)), result(snapshots.delete(entry.id))]);
    });
}
