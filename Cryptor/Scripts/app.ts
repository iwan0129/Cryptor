const dataAlgorithmStorageKey = "cryptor.data-algorithm";
const fileBufferSizeStorageKey = "cryptor.file-buffer-size";
const keyRevealStorageKey = (field: string): string => `cryptor.key-reveal.${field}`;

interface CryptorWebView {
    postMessageWithAdditionalObjects?(message: string, additionalObjects: File[]): void;
    addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
}

interface CryptorPreferences {
    getDataAlgorithm(): string;
    setDataAlgorithm(algorithm: string): void;
    getFileBufferSize(): number;
    setFileBufferSize(size: number): void;
    getKeyReveal(field: string): boolean;
    setKeyReveal(field: string, visible: boolean): void;
}

interface CryptorDropFiles {
    waitForPaths(timeoutMs: number): Promise<string[]>;
    getDiagnostics(): Record<string, unknown> & { bufferedPaths: number };
}

interface Window {
    chrome?: { webview?: CryptorWebView };
    cryptorPreferences?: CryptorPreferences;
    cryptorDropFiles?: CryptorDropFiles;
}

interface DropDiagnostics {
    dropFired: boolean;
    fileCount: number;
    posted: boolean;
    postError: string | null;
    hostReplies: number;
    hostPaths: number;
}

window.cryptorPreferences = {
    getDataAlgorithm: (): string => localStorage.getItem(dataAlgorithmStorageKey) ?? "AESGCM",
    setDataAlgorithm: (algorithm: string): void => localStorage.setItem(dataAlgorithmStorageKey, algorithm),
    getFileBufferSize: (): number => Number(localStorage.getItem(fileBufferSizeStorageKey)) || 65536,
    setFileBufferSize: (size: number): void => localStorage.setItem(fileBufferSizeStorageKey, String(size)),
    getKeyReveal: (field: string): boolean => localStorage.getItem(keyRevealStorageKey(field)) === "1",
    setKeyReveal: (field: string, visible: boolean): void => {
        if (visible) {
            localStorage.setItem(keyRevealStorageKey(field), "1");
        } else {
            localStorage.removeItem(keyRevealStorageKey(field));
        }
    }
};

window.cryptorDropFiles = (() => {
    // Keep every pending waitForPaths promise so overlapping drops all resolve
    // on the next host reply instead of replacing each other.
    const waiters: Array<(paths: string[]) => void> = [];
    // Host replies can arrive before Blazor calls waitForPaths (several interop
    // hops separate the drop event from the call), so buffer them instead of
    // dropping them on the floor.
    const receivedPaths: string[] = [];
    const diagnostics: DropDiagnostics = {
        dropFired: false,
        fileCount: 0,
        posted: false,
        postError: null,
        hostReplies: 0,
        hostPaths: 0
    };

    document.addEventListener("dragover", (event: DragEvent) => {
        if (event.dataTransfer && [...event.dataTransfer.types].includes("Files")) {
            event.preventDefault();
            event.dataTransfer.dropEffect = "copy";
        }
    });

    document.addEventListener("drop", (event: DragEvent) => {
        diagnostics.dropFired = true;
        if (!event.dataTransfer || ![...event.dataTransfer.types].includes("Files")) {
            return;
        }

        event.preventDefault();

        // The page never learns the absolute paths of dropped files; hand the
        // File objects to the WebView2 host, which resolves their paths natively.
        const bridge = window.chrome?.webview;
        const files = [...event.dataTransfer.files];
        diagnostics.fileCount = files.length;
        if (bridge && typeof bridge.postMessageWithAdditionalObjects === "function" && files.length > 0) {
            try {
                bridge.postMessageWithAdditionalObjects("cryptor-file-drop", files);
                diagnostics.posted = true;
            } catch (error) {
                diagnostics.postError = String(error);
                console.error("cryptor drop: postMessageWithAdditionalObjects failed", error);
            }
        }
    });

    if (window.chrome?.webview) {
        window.chrome.webview.addEventListener("message", (event: MessageEvent) => {
            const data = event.data as { type?: string; paths?: string[] } | null;
            if (data && data.type === "cryptor-file-drop" && Array.isArray(data.paths)) {
                diagnostics.hostReplies++;
                diagnostics.hostPaths += data.paths.length;
                receivedPaths.push(...data.paths);
                if (waiters.length > 0) {
                    const paths = receivedPaths.splice(0);
                    const pending = waiters.splice(0);
                    pending.forEach(resolve => resolve(paths));
                }
            }
        });
    }

    return {
        // Resolves with the dropped file paths; buffered paths count too.
        waitForPaths: (timeoutMs: number): Promise<string[]> => new Promise<string[]>(resolve => {
            if (receivedPaths.length > 0) {
                resolve(receivedPaths.splice(0));
                return;
            }
            waiters.push(resolve);
            setTimeout(() => {
                // Settle this promise independently: a later overlapping drop may
                // have taken the waiter slot, but this caller must not hang.
                const index = waiters.indexOf(resolve);
                if (index >= 0) {
                    waiters.splice(index, 1);
                }
                resolve(receivedPaths.splice(0));
            }, timeoutMs);
        }),
        // Lets the page report which link of the drop round-trip failed.
        getDiagnostics: () => ({ ...diagnostics, bufferedPaths: receivedPaths.length })
    };
})();