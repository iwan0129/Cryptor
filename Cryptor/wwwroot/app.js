const dataAlgorithmStorageKey = "cryptor.data-algorithm";
const fileBufferSizeStorageKey = "cryptor.file-buffer-size";
const keyRevealStorageKey = field => `cryptor.key-reveal.${field}`;

window.cryptorPreferences = {
    getDataAlgorithm: () => localStorage.getItem(dataAlgorithmStorageKey) ?? "AESGCM",
    setDataAlgorithm: algorithm => localStorage.setItem(dataAlgorithmStorageKey, algorithm),
    getFileBufferSize: () => Number(localStorage.getItem(fileBufferSizeStorageKey)) || 65536,
    setFileBufferSize: size => localStorage.setItem(fileBufferSizeStorageKey, String(size)),
    getKeyReveal: field => localStorage.getItem(keyRevealStorageKey(field)) === "1",
    setKeyReveal: (field, visible) => visible
        ? localStorage.setItem(keyRevealStorageKey(field), "1")
        : localStorage.removeItem(keyRevealStorageKey(field))
};

window.cryptorDropFiles = (() => {
    let pending = [];

    document.addEventListener("dragover", event => {
        if (event.dataTransfer) {
            event.preventDefault();
            event.dataTransfer.dropEffect = "copy";
        }
    });

    document.addEventListener("drop", event => {
        if (!event.dataTransfer) {
            return;
        }

        event.preventDefault();

        // The web content cannot see absolute paths of dropped files; hand the
        // File objects to the WebView2 host, which resolves their paths natively.
        const bridge = window.chrome && window.chrome.webview;
        if (bridge && event.dataTransfer.files.length > 0) {
            bridge.postMessageWithAdditionalObjects("cryptor-file-drop", event.dataTransfer.files);
        }
    });

    if (window.chrome && window.chrome.webview) {
        window.chrome.webview.addEventListener("message", event => {
            if (event.data && event.data.type === "cryptor-file-drop" && Array.isArray(event.data.paths)) {
                pending.push(...event.data.paths);
            }
        });
    }

    return {
        take: () => {
            const result = pending;
            pending = [];
            return result;
        }
    };
})();