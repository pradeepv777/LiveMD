function createSocket() {
    const handlers = new Map();
    const pendingAcks = new Map();
    let ws = null;
    let ackSeq = 0;
    let reconnectDelay = 500;
    let reconnectTimer = null;
    let manuallyClosed = false;

    function trigger(event, arg) {
        const list = handlers.get(event);
        if (!list) return;
        for (const fn of list) fn(arg);
    }

    function rejectPending(error) {
        for (const cb of pendingAcks.values()) cb({ ok: false, error });
        pendingAcks.clear();
    }

    function connect() {
        const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
        ws = new WebSocket(`${proto}//${window.location.host}/ws`);

        ws.addEventListener("open", () => {
            reconnectDelay = 500;
            trigger("connect");
        });

        ws.addEventListener("message", (event) => {
            let msg;
            try {
                msg = JSON.parse(event.data);
            } catch {
                return;
            }
            if (msg.type === "save-ack" || msg.type === "delete-ack") {
                const cb = pendingAcks.get(msg.id);
                if (cb) {
                    pendingAcks.delete(msg.id);
                    cb({ ok: Boolean(msg.ok), error: msg.error });
                }
                return;
            }
            if (msg.type === "load-document") trigger("load-document", msg.content);
            else if (msg.type === "receive-changes") trigger("receive-changes", msg.data);
            else if (msg.type === "document-deleted") trigger("document-deleted");
            else if (msg.type === "db-error") trigger("db-error", msg.message);
        });

        ws.addEventListener("error", () => {
            trigger("connect_error");
        });

        ws.addEventListener("close", () => {
            rejectPending("Disconnected");
            if (manuallyClosed) return;
            trigger("disconnect");
            clearTimeout(reconnectTimer);
            reconnectTimer = setTimeout(connect, reconnectDelay);
            reconnectDelay = Math.min(reconnectDelay * 2, 10000);
        });
    }

    connect();

    return {
        on(event, fn) {
            if (!handlers.has(event)) handlers.set(event, []);
            handlers.get(event).push(fn);
        },
        emit(event, payload, ack) {
            if (!ws || ws.readyState !== WebSocket.OPEN) {
                if (typeof ack === "function") ack({ ok: false, error: "Offline" });
                return;
            }
            if (event === "get-document") {
                ws.send(JSON.stringify({ type: "get-document", docId: payload }));
            } else if (event === "send-changes") {
                ws.send(JSON.stringify({ type: "send-changes", data: payload }));
            } else if (event === "save-document") {
                const id = ++ackSeq;
                if (typeof ack === "function") pendingAcks.set(id, ack);
                ws.send(JSON.stringify({ type: "save-document", id, data: payload }));
            } else if (event === "delete-document") {
                const id = ++ackSeq;
                if (typeof payload === "function") pendingAcks.set(id, payload);
                ws.send(JSON.stringify({ type: "delete-document", id }));
            }
        },
        disconnect() {
            manuallyClosed = true;
            clearTimeout(reconnectTimer);
            rejectPending("Closed");
            if (ws) ws.close();
        }
    };
}

const socket = createSocket();

const shell = document.querySelector(".app-shell");
const editor = document.getElementById("editor");
const preview = document.getElementById("preview");
const docNameInput = document.getElementById("doc-name");
const connectionStatus = document.getElementById("connection-status");
const statusLabel = connectionStatus.querySelector(".status-label");
const saveStatus = document.getElementById("save-status");
const wordCountEl = document.getElementById("word-count");
const charCountEl = document.getElementById("char-count");
const lineCountEl = document.getElementById("line-count");
const toastEl = document.getElementById("toast");

function generateShortId() {
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    const bytes = crypto.getRandomValues(new Uint8Array(12));
    return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

const params = new URLSearchParams(window.location.search);
const pathDoc = window.location.pathname.slice(1);
const requestedDoc = pathDoc || params.get("doc");
let currentDocId;
if (requestedDoc) {
    currentDocId = sanitizeDocId(requestedDoc);
} else {
    currentDocId = generateShortId();
    window.history.replaceState(null, "", `/${currentDocId}${window.location.hash}`);
}

// End-to-end encryption (AES-256-GCM); key stays in URL #hash and is never sent to the server
const E2EE_PREFIX = "e2ee:v1:";
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
let encryptionKey = null;
let keyReady = null;
let lockedForKeyMismatch = false;
let hasInvalidKey = false;
let hasUnsavedLocalEdit = false;
let lastEncrypted = null;

function bytesToBase64Url(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str) {
    const padded = str.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(str.length / 4) * 4, "=");
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

async function initEncryptionKey() {
    if (!window.crypto || !window.crypto.subtle) {
        saveStatus.textContent = "Encryption requires HTTPS or localhost";
        return null;
    }
    const rawHash = window.location.hash.slice(1);
    const hashParams = new URLSearchParams(rawHash);
    const encoded = hashParams.get("key") || rawHash;
    if (encoded) {
        try {
            const raw = base64UrlToBytes(encoded);
            if (raw.length === 16 || raw.length === 32) {
                encryptionKey = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
                return encryptionKey;
            }
        } catch {
            // Fall through and treat as invalid key when decrypting
        }
        hasInvalidKey = true;
        return null;
    }
    encryptionKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", encryptionKey));
    window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}#${bytesToBase64Url(raw)}`);
    return encryptionKey;
}

async function encryptContent(plaintext) {
    if (!encryptionKey) return plaintext;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        encryptionKey,
        textEncoder.encode(plaintext)
    );
    return `${E2EE_PREFIX}${bytesToBase64Url(iv)}:${bytesToBase64Url(new Uint8Array(ciphertext))}`;
}

async function decryptContent(payload) {
    if (!payload) return "";
    if (!payload.startsWith(E2EE_PREFIX)) return payload;
    if (!encryptionKey) throw new Error("Missing key");
    const [ivPart, dataPart] = payload.slice(E2EE_PREFIX.length).split(":");
    if (!ivPart || !dataPart) throw new Error("Corrupted payload");
    const plainBuffer = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: base64UrlToBytes(ivPart) },
        encryptionKey,
        base64UrlToBytes(dataPart)
    );
    return textDecoder.decode(plainBuffer);
}

keyReady = initEncryptionKey();
let saveTimer = null;
let toastTimer = null;
let mermaidTimer = null;
let mermaidSeq = 0;
let allowUnload = false;

marked.setOptions({
    gfm: true,
    breaks: true
});

function configureMermaid(themeOverride) {
    if (typeof mermaid === "undefined") return;
    const mode = themeOverride || document.documentElement.dataset.theme || "light";
    const isDark = mode === "dark";
    mermaid.initialize({
        startOnLoad: false,
        securityLevel: "strict",
        theme: "base",
        themeVariables: isDark
            ? {
                  darkMode: true,
                  background: "#252525",
                  primaryColor: "#2E3438",
                  primaryTextColor: "#EAEAEA",
                  primaryBorderColor: "#5BA4D6",
                  lineColor: "#A0A0A0",
                  secondaryColor: "#212121",
                  tertiaryColor: "#1E1E1E",
                  nodeTextColor: "#EAEAEA",
                  edgeLabelBackground: "#252525"
              }
            : {
                  darkMode: false,
                  background: "#FFFFFF",
                  primaryColor: "#E6F0F7",
                  primaryTextColor: "#1B2430",
                  primaryBorderColor: "#1F5F8B",
                  lineColor: "#5D6B7E",
                  secondaryColor: "#F5F7FA",
                  tertiaryColor: "#EEF1F4",
                  nodeTextColor: "#1B2430",
                  edgeLabelBackground: "#FFFFFF"
              }
    });
}

async function renderMermaidBlocks(themeOverride) {
    if (typeof mermaid === "undefined") return;
    const codeBlocks = preview.querySelectorAll("pre > code.language-mermaid");
    if (!codeBlocks.length) return;

    configureMermaid(themeOverride);

    for (const codeEl of codeBlocks) {
        const pre = codeEl.parentElement;
        const source = codeEl.textContent.trim();
        const container = document.createElement("div");
        if (!source) {
            container.className = "mermaid-error";
            container.textContent = "Mermaid block is empty.";
            pre.replaceWith(container);
            continue;
        }
        try {
            const id = `mermaid-diagram-${++mermaidSeq}`;
            const { svg } = await mermaid.render(id, source);
            container.className = "mermaid";
            container.innerHTML = svg;
        } catch {
            container.className = "mermaid-error";
            container.textContent = "Waiting for valid Mermaid syntax...";
        }
        pre.replaceWith(container);
    }
}

function sanitizeDocId(value) {
    const cleaned = value
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9-_]/g, "-")
        .replace(/-+/g, "-")
        .replace(/^-|-$/g, "")
        .slice(0, 64);
    return cleaned || "default-doc";
}

function showToast(message) {
    toastEl.textContent = message;
    toastEl.classList.add("is-visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
        toastEl.classList.remove("is-visible");
    }, 2000);
}

function setConnectionState(state, label) {
    connectionStatus.dataset.state = state;
    statusLabel.textContent = label;
}

function updateStats(text) {
    const trimmed = text.trim();
    const words = trimmed ? trimmed.split(/\s+/).length : 0;
    const chars = text.length;
    const lines = text ? text.split("\n").length : 1;

    wordCountEl.textContent = `${words} ${words === 1 ? "word" : "words"}`;
    charCountEl.textContent = `${chars} ${chars === 1 ? "character" : "characters"}`;
    lineCountEl.textContent = `${lines} ${lines === 1 ? "line" : "lines"}`;
}

function updatePreview(mermaidTheme) {
    const content = editor.value;
    if (!content.trim()) {
        preview.innerHTML = '<p class="preview-empty">Preview appears here as you write.</p>';
    } else if (typeof DOMPurify !== "undefined") {
        preview.innerHTML = DOMPurify.sanitize(marked.parse(content));
        clearTimeout(mermaidTimer);
        mermaidTimer = setTimeout(() => renderMermaidBlocks(mermaidTheme), 150);
    } else {
        preview.textContent = content;
    }
    updateStats(content);
}

function flushSave() {
    if (!saveTimer || lockedForKeyMismatch) return;
    clearTimeout(saveTimer);
    saveTimer = null;
    if (lastEncrypted !== null) {
        socket.emit("save-document", lastEncrypted);
    }
}

function scheduleSave(content) {
    if (lockedForKeyMismatch) return;
    saveStatus.textContent = "Encrypting...";
    clearTimeout(saveTimer);
    saveTimer = setTimeout(async () => {
        saveTimer = null;
        try {
            await keyReady;
            const payload = await encryptContent(content);
            lastEncrypted = payload;
            socket.emit("save-document", payload, (res) => {
                if (res && res.ok) {
                    if (!saveTimer) hasUnsavedLocalEdit = false;
                    const now = new Date();
                    const time = now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
                    saveStatus.textContent = encryptionKey ? `Encrypted & saved at ${time}` : `Saved at ${time}`;
                } else {
                    saveStatus.textContent = (res && res.error) || "Save failed";
                }
            });
        } catch {
            saveStatus.textContent = "Encryption failed";
        }
    }, 450);
}

async function broadcastAndSave() {
    if (lockedForKeyMismatch) return;
    hasUnsavedLocalEdit = true;
    const content = editor.value;
    updatePreview();
    scheduleSave(content);
    try {
        await keyReady;
        const payload = await encryptContent(content);
        lastEncrypted = payload;
        socket.emit("send-changes", payload);
    } catch {
        saveStatus.textContent = "Encryption failed";
    }
}

function openDocument(docId) {
    const nextId = sanitizeDocId(docId);
    if (nextId === currentDocId && docNameInput.value === nextId) return;

    flushSave();
    allowUnload = true;
    window.location.href = `/${nextId}`;
}

function applyFormat(action) {
    const start = editor.selectionStart;
    const end = editor.selectionEnd;
    const selected = editor.value.slice(start, end);
    let replacement = "";
    let cursorOffset = 0;

    switch (action) {
        case "bold":
            replacement = `**${selected || "bold text"}**`;
            cursorOffset = selected ? replacement.length : 2;
            break;
        case "italic":
            replacement = `*${selected || "italic text"}*`;
            cursorOffset = selected ? replacement.length : 1;
            break;
        case "heading":
            replacement = `## ${selected || "Heading"}`;
            cursorOffset = replacement.length;
            break;
        case "quote":
            replacement = `> ${selected || "Quote"}`;
            cursorOffset = replacement.length;
            break;
        case "code":
            replacement = `\`${selected || "code"}\``;
            cursorOffset = selected ? replacement.length : 1;
            break;
        case "codeblock":
            replacement = `\`\`\`\n${selected || "code"}\n\`\`\``;
            cursorOffset = selected ? replacement.length : 4;
            break;
        case "list":
            replacement = `- ${selected || "List item"}`;
            cursorOffset = replacement.length;
            break;
        case "task":
            replacement = `- [ ] ${selected || "Task"}`;
            cursorOffset = replacement.length;
            break;
        case "link":
            replacement = `[${selected || "Link text"}](https://example.com)`;
            cursorOffset = replacement.length;
            break;
        default:
            return;
    }

    editor.focus();
    editor.setRangeText(replacement, start, end, "end");
    if (!selected && ["bold", "italic", "code", "codeblock"].includes(action)) {
        const innerLen = replacement.length - cursorOffset * 2;
        editor.setSelectionRange(start + cursorOffset, start + cursorOffset + innerLen);
    }
    broadcastAndSave();
}

function setView(view) {
    shell.dataset.view = view;
    document.querySelectorAll(".view-btn").forEach((btn) => {
        const active = btn.dataset.view === view;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-selected", String(active));
    });
}

function initTheme() {
    const saved = localStorage.getItem("draftpad-theme");
    if (saved === "dark" || saved === "light") {
        document.documentElement.dataset.theme = saved;
    } else if (window.matchMedia("(prefers-color-scheme: dark)").matches) {
        document.documentElement.dataset.theme = "dark";
    }
}

const docNameStorageKey = `draftpad-name:${currentDocId}`;
const GENERATED_ID_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z0-9]{12})$/i;
const defaultDocLabel = GENERATED_ID_RE.test(currentDocId) ? "untitled-note" : currentDocId;

initTheme();
if (window.matchMedia("(max-width: 760px)").matches) {
    setView("edit");
}
docNameInput.value = localStorage.getItem(docNameStorageKey) || defaultDocLabel;
updatePreview();

// Socket lifecycle
socket.on("connect", () => {
    setConnectionState("connected", "Connected");
    socket.emit("get-document", currentDocId);
});

socket.on("disconnect", () => {
    setConnectionState("offline", "Disconnected");
});

socket.on("connect_error", () => {
    setConnectionState("offline", "Reconnecting");
});

socket.on("load-document", async (content) => {
    try {
        await keyReady;
        if (hasInvalidKey) throw new Error("Invalid key");
        if (hasUnsavedLocalEdit) {
            lockedForKeyMismatch = false;
            editor.disabled = false;
            scheduleSave(editor.value);
            return;
        }
        const plain = await decryptContent(content || "");
        lockedForKeyMismatch = false;
        editor.disabled = false;
        editor.value = plain;
        lastEncrypted = content || null;
        updatePreview();
        saveStatus.textContent = encryptionKey ? "Synced (E2EE)" : "Synced";
    } catch {
        lockedForKeyMismatch = true;
        editor.disabled = true;
        editor.value = "";
        updatePreview();
        saveStatus.textContent = "Cannot decrypt: wrong or missing #key in URL";
        showToast("Wrong or missing encryption key");
    }
});

socket.on("db-error", (message) => {
    saveStatus.textContent = message;
});

socket.on("document-deleted", () => {
    clearTimeout(saveTimer);
    saveTimer = null;
    hasUnsavedLocalEdit = false;
    lastEncrypted = null;
    editor.value = "";
    updatePreview();
    saveStatus.textContent = "Deleted by collaborator";
    showToast("This document was deleted");
});

socket.on("receive-changes", async (payload) => {
    try {
        await keyReady;
        const content = await decryptContent(payload);
        const start = editor.selectionStart;
        const end = editor.selectionEnd;
        editor.value = content;
        lastEncrypted = payload;
        editor.setSelectionRange(
            Math.min(start, content.length),
            Math.min(end, content.length)
        );
        updatePreview();
        saveStatus.textContent = "Updated by collaborator";
    } catch {
        saveStatus.textContent = "Cannot decrypt incoming update";
    }
});

// Editor input and keyboard shortcuts
editor.addEventListener("input", broadcastAndSave);

editor.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "b") {
        event.preventDefault();
        applyFormat("bold");
    } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "i") {
        event.preventDefault();
        applyFormat("italic");
    }
});

// Document name switching and local persistence
function persistDocName(value) {
    const cleaned = sanitizeDocId(value);
    if (cleaned === currentDocId) {
        localStorage.removeItem(docNameStorageKey);
    } else {
        localStorage.setItem(docNameStorageKey, cleaned);
    }
    return cleaned;
}

docNameInput.addEventListener("input", () => {
    persistDocName(docNameInput.value);
});

docNameInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
        event.preventDefault();
        openDocument(docNameInput.value);
    }
});

docNameInput.addEventListener("blur", () => {
    docNameInput.value = persistDocName(docNameInput.value);
});

// New document button
document.getElementById("btn-new-doc").addEventListener("click", () => {
    if (editor.value.trim().length > 0) {
        const confirmed = window.confirm("Start a new document? Unsaved progress may be lost.");
        if (!confirmed) return;
    }
    allowUnload = true;
    window.location.href = `/${generateShortId()}`;
});

// Delete document button
document.getElementById("btn-delete-doc").addEventListener("click", () => {
    const confirmed = window.confirm("Permanently delete this document for everyone with the link?");
    if (!confirmed) return;

    clearTimeout(saveTimer);
    saveTimer = null;

    socket.emit("delete-document", (res) => {
        if (res && res.ok) {
            localStorage.removeItem(docNameStorageKey);
            allowUnload = true;
            window.location.href = "/";
        } else {
            showToast((res && res.error) || "Could not delete document");
        }
    });
});

// Formatting buttons
document.querySelectorAll(".tool-btn[data-action]").forEach((btn) => {
    btn.addEventListener("click", () => applyFormat(btn.dataset.action));
});

// View switcher
document.querySelectorAll(".view-btn[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => setView(btn.dataset.view));
});

// Theme toggle
document.getElementById("btn-theme").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("draftpad-theme", next);
    updatePreview();
});

// Copy raw Markdown
document.getElementById("btn-copy").addEventListener("click", async () => {
    try {
        await navigator.clipboard.writeText(editor.value);
        showToast("Markdown copied");
    } catch {
        showToast("Could not copy text");
    }
});

// Download dropdown (.md and PDF)
const downloadDropdown = document.getElementById("download-dropdown");
const downloadBtn = document.getElementById("btn-download");
const downloadMenu = document.getElementById("download-menu");

function setDownloadMenuOpen(open) {
    downloadMenu.hidden = !open;
    downloadBtn.setAttribute("aria-expanded", String(open));
}

downloadBtn.addEventListener("click", (event) => {
    event.stopPropagation();
    setDownloadMenuOpen(downloadMenu.hidden);
});

document.addEventListener("click", (event) => {
    if (!downloadDropdown.contains(event.target)) {
        setDownloadMenuOpen(false);
    }
});

document.getElementById("download-md").addEventListener("click", () => {
    setDownloadMenuOpen(false);
    const fileName = sanitizeDocId(docNameInput.value);
    const blob = new Blob([editor.value], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${fileName}.md`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${fileName}.md`);
});

document.getElementById("download-pdf").addEventListener("click", async () => {
    setDownloadMenuOpen(false);
    const fileName = sanitizeDocId(docNameInput.value);
    const previousTitle = document.title;
    const wasDark = document.documentElement.dataset.theme === "dark";
    document.title = fileName;

    if (wasDark && editor.value.includes("```mermaid")) {
        updatePreview("light");
        clearTimeout(mermaidTimer);
        await renderMermaidBlocks("light");
    }

    const restore = () => {
        document.title = previousTitle;
        if (wasDark && editor.value.includes("```mermaid")) {
            updatePreview("dark");
        }
        window.removeEventListener("afterprint", restore);
    };
    window.addEventListener("afterprint", restore);
    window.print();
    setTimeout(restore, 1000);
});

// Share link
document.getElementById("btn-share").addEventListener("click", async () => {
    const shareUrl = `${window.location.origin}/${currentDocId}${window.location.hash}`;
    try {
        await navigator.clipboard.writeText(shareUrl);
        showToast("Share link copied");
    } catch {
        showToast("Could not copy link");
    }
});

// Sync scroll toggle
const previewPane = document.querySelector(".pane-preview");
const syncScrollBtn = document.getElementById("btn-sync-scroll");
let syncScrollEnabled = localStorage.getItem("draftpad-sync-scroll") !== "false";
let activeScrollSource = null;
let scrollReleaseTimer = null;

function renderSyncScrollState() {
    syncScrollBtn.classList.toggle("is-active", syncScrollEnabled);
    syncScrollBtn.setAttribute("aria-pressed", String(syncScrollEnabled));
}

function syncScroll(fromEl, toEl) {
    if (!syncScrollEnabled || shell.dataset.view !== "split") return;
    if (activeScrollSource && activeScrollSource !== fromEl) return;

    activeScrollSource = fromEl;
    const fromMax = fromEl.scrollHeight - fromEl.clientHeight;
    const toMax = toEl.scrollHeight - toEl.clientHeight;
    const ratio = fromMax > 0 ? fromEl.scrollTop / fromMax : 0;
    toEl.scrollTop = ratio * Math.max(0, toMax);

    clearTimeout(scrollReleaseTimer);
    scrollReleaseTimer = setTimeout(() => {
        activeScrollSource = null;
    }, 60);
}

renderSyncScrollState();

syncScrollBtn.addEventListener("click", () => {
    syncScrollEnabled = !syncScrollEnabled;
    localStorage.setItem("draftpad-sync-scroll", String(syncScrollEnabled));
    renderSyncScrollState();
    showToast(syncScrollEnabled ? "Sync scroll on" : "Sync scroll off");
});

editor.addEventListener("scroll", () => syncScroll(editor, previewPane));
previewPane.addEventListener("scroll", () => syncScroll(previewPane, editor));

// Markdown guide modal
const helpModal = document.getElementById("help-modal");
const helpBtn = document.getElementById("btn-help");
const helpCloseBtn = document.getElementById("btn-help-close");

function setHelpOpen(open) {
    helpModal.hidden = !open;
    helpBtn.setAttribute("aria-expanded", String(open));
    if (open) {
        helpCloseBtn.focus();
    } else {
        helpBtn.focus();
    }
}

helpBtn.addEventListener("click", () => setHelpOpen(true));
helpCloseBtn.addEventListener("click", () => setHelpOpen(false));
helpModal.addEventListener("click", (event) => {
    if (event.target === helpModal) setHelpOpen(false);
});
document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    if (!helpModal.hidden) {
        setHelpOpen(false);
    } else if (!downloadMenu.hidden) {
        setDownloadMenuOpen(false);
        downloadBtn.focus();
    }
});

window.addEventListener("beforeunload", (event) => {
    if (!allowUnload && editor.value.trim().length > 0) {
        event.preventDefault();
        event.returnValue = "";
    }
});

window.addEventListener("pagehide", () => {
    flushSave();
    socket.disconnect();
});
