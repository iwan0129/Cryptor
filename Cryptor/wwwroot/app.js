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