import { MAX_WORKSPACE_BYTES } from './workspace-format.js';

const storageLabel = size => size >= 1024 * 1024 ? (size / (1024 * 1024)).toLocaleString('en-US', { maximumFractionDigits: 1 }) + ' MiB' : size.toLocaleString('en-US') + ' B';
const downloadName = name => (name.replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').slice(0, 120) || 'workspace') + '.blworkspace';

export function setupWorkspaces({ rpc, getState, getBusy, action, captureView, restoreView, confirmDiscard, downloadBlob, status, element, bytesLabel, onSaved }) {
    const $ = id => document.getElementById(id);
    const dialog = $('workspace-dialog');
    const list = $('workspace-list');
    const name = $('workspace-name');
    let active = null;
    let saved = false;
    let listing = null;
    let draftName = null;
    let version = 0;
    let channel;
    try { channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('binarylab-workspaces') : null; } catch { /* Storage still works without cross-tab notifications. */ }

    function notice(message, error = false) {
        $('workspace-status').textContent = message;
        $('workspace-status').classList.toggle('error', error);
    }

    function updateControls() {
        const busy = getBusy();
        const open = !!getState().primary;
        $('workspaces').disabled = $('workspace-close').disabled = busy;
        $('workspace-save').disabled = busy || !open || !listing;
        $('workspace-update').hidden = !active;
        $('workspace-update').disabled = busy || !active || !open || !listing;
        name.disabled = busy || !open;
        $('workspace-export').disabled = busy || !open;
        $('workspace-import').disabled = busy;
        for (const button of list.querySelectorAll('button')) button.disabled = busy;
        $('workspace-current').textContent = !open ? 'Open a binary file or restore a saved workspace.' : active
            ? 'Current workspace: ' + active.name + (saved ? ' · Snapshot saved' : ' · Unsaved changes')
            : 'Current files are ready to save as a workspace.';
    }

    function changed(detach = false) {
        saved = false;
        if (detach) { active = null; draftName = null; }
        updateControls();
    }

    function setSaved(entry) {
        active = entry;
        draftName = null;
        saved = true;
        onSaved?.();
        name.value = entry.name;
        updateControls();
    }

    function button(label, callback, title = label) {
        const item = element('button', 'button compact', label);
        item.type = 'button';
        item.title = title;
        item.onclick = callback;
        return item;
    }

    function render() {
        if (!listing) { list.replaceChildren(); $('workspace-usage').textContent = ''; updateControls(); return; }
        $('workspace-usage').textContent = listing.entries.length + ' / ' + listing.maxCount + ' workspaces · ' + storageLabel(listing.bytes) + ' / ' + storageLabel(listing.maxBytes);
        const nodes = listing.entries.map(entry => {
            const row = element('article', 'workspace-entry');
            const info = element('div', 'workspace-entry-info');
            info.append(element('strong', '', entry.name),
                element('span', '', 'A · ' + entry.primary.name + ' · ' + bytesLabel(entry.primary.length)));
            if (entry.comparison) info.append(element('span', '', 'B · ' + entry.comparison.name + ' · ' + bytesLabel(entry.comparison.length)));
            info.append(element('small', '', new Date(entry.updated).toLocaleString() + ' · ' + storageLabel(entry.size)));
            const actions = element('div', 'workspace-entry-actions');
            actions.append(button('Open', () => openSaved(entry), 'Open ' + entry.name),
                button('Download', () => run(async () => downloadBlob(downloadName(entry.name), await rpc('workspaceDownload', { expected: entry }))), 'Download ' + entry.name),
                button('Delete', () => remove(entry), 'Delete ' + entry.name));
            row.append(info, actions);
            return row;
        });
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No saved workspaces yet. Save the current files to return to them later.'));
        list.replaceChildren(...nodes);
        updateControls();
    }

    async function refresh() {
        const current = ++version;
        try {
            const response = await rpc('workspaceList');
            if (version !== current) return;
            listing = response;
            if (active && !response.entries.some(entry => entry.id === active.id && entry.version === active.version)) {
                active = null;
                saved = false;
            }
            render();
        } catch (error) {
            if (version !== current) return;
            listing = null;
            render();
            notice(error.message, true);
        }
    }

    function run(callback) {
        return action(async () => {
            try { await callback(); }
            catch (error) { notice(error.message, true); status(error.message, true); await refresh(); }
        });
    }

    function save(update) {
        return run(async () => {
            notice('Saving workspace…');
            const entry = await rpc('workspaceSave', { name: name.value, view: captureView(), expected: update ? active : null });
            setSaved(entry);
            channel?.postMessage({ id: entry.id, version: entry.version });
            await refresh();
            notice('Saved ' + entry.name + '.');
            status('Saved workspace ' + entry.name + ' locally.');
        });
    }

    function openSaved(entry) {
        if (!confirmDiscard()) return;
        return run(async () => {
            notice('Restoring workspace…');
            const snapshot = await rpc('workspaceLoad', { expected: entry });
            await restoreView(snapshot);
            setSaved(snapshot.entry);
            dialog.close();
            status('Restored workspace ' + snapshot.entry.name + '.');
        });
    }

    function remove(entry) {
        if (!window.confirm('Delete the saved workspace "' + entry.name + '" from this browser?')) return;
        return run(async () => {
            await rpc('workspaceDelete', { expected: entry });
            if (active?.id === entry.id) changed(true);
            channel?.postMessage({ id: entry.id, version: null });
            await refresh();
            notice('Deleted ' + entry.name + '.');
        });
    }

    $('workspaces').onclick = () => {
        if (!active && getState().primary) name.value = draftName ?? getState().primary.name.slice(0, 128);
        else if (active) name.value = active.name;
        notice('');
        listing = null;
        render();
        dialog.showModal();
        refresh();
    };
    $('workspace-close').onclick = () => dialog.close();
    dialog.addEventListener('cancel', event => { if (getBusy()) event.preventDefault(); });
    $('workspace-form').onsubmit = event => { event.preventDefault(); save(false); };
    $('workspace-update').onclick = () => { if (active && $('workspace-form').reportValidity()) save(true); };
    $('workspace-export').onclick = () => {
        if (!$('workspace-form').reportValidity()) return;
        run(async () => {
            notice('Preparing portable workspace…');
            const blob = await rpc('workspaceExport', { name: name.value, view: captureView() });
            downloadBlob(downloadName(name.value.trim()), blob);
            notice('Downloaded portable workspace.');
        });
    };
    $('workspace-import').onclick = () => $('workspace-file').click();
    $('workspace-file').onchange = event => {
        const file = event.target.files[0];
        event.target.value = '';
        if (!file) return;
        if (file.size > MAX_WORKSPACE_BYTES) { notice('Workspace file exceeds its size limit.', true); return; }
        if (!confirmDiscard()) return;
        run(async () => {
            notice('Verifying portable workspace…');
            const snapshot = await rpc('workspaceImport', { file });
            await restoreView(snapshot);
            changed(true);
            draftName = name.value = snapshot.name;
            dialog.close();
            status('Imported workspace ' + snapshot.name + '. Save it to keep a local snapshot.');
        });
    };
    if (channel) channel.onmessage = ({ data }) => {
        if (active?.id === data?.id && active.version !== data.version) {
            changed(true);
            if (dialog.open) notice('The saved workspace changed in another tab. Open the updated copy or save the current files as a new workspace.');
        }
        if (dialog.open && !getBusy()) refresh();
    };
    updateControls();
    return { updateControls, changed, isSaved: () => saved };
}
