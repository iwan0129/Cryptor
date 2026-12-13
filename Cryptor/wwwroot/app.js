const dataAlgorithmStorageKey = "cryptor.data-algorithm";
const fileBufferSizeStorageKey = "cryptor.file-buffer-size";

window.cryptorPreferences = {
    getDataAlgorithm: () => localStorage.getItem(dataAlgorithmStorageKey) ?? "AESGCM",
    setDataAlgorithm: algorithm => localStorage.setItem(dataAlgorithmStorageKey, algorithm),
    getFileBufferSize: () => Number(localStorage.getItem(fileBufferSizeStorageKey)) || 65536,
    setFileBufferSize: size => localStorage.setItem(fileBufferSizeStorageKey, String(size))
};