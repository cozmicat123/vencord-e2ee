import type { CloudUpload, MessageAttachment } from "@vencord/discord-types";
import { showToast, UserStore } from "@webpack/common";

import { type ByteStreamReader, decryptStream, encryptStream } from "./crypto";
import { decryptFileBytes, terminateFileWorker } from "./fileWorker";
import { addEncSuffix, isEncryptedFilename, randomFor } from "./fileNames";
import { isForced, keyFor, prepare } from "./forcedKeys";
import { getEffectiveKey, getSelectedPreset, getUserKey, shouldEncryptChannel } from "./state";

export const AUTO_DECRYPT_IMAGE_MAX = 6 * 1024 * 1024;
export const MAX_DECRYPT_BYTES = 256 * 1024 * 1024;
const STREAM_BLOB_BATCH_BYTES = 4 * 1024 * 1024;
const MAX_CACHE_ENTRIES = 100;
const ENCRYPTED_UPLOAD_MARK = Symbol("aegiresEncryptedUpload");

export type MediaKind = "image" | "video" | "audio" | "file";
export type MediaStatus = "locked" | "loading" | "ready" | "failed" | "too_large";

export interface MediaState {
    status: MediaStatus;
    channelId: string;
    blobUrl?: string;
    mime: string;
    kind: MediaKind;
    error?: string;
}

const EXT_TO_MIME: Readonly<Record<string, string>> = {
    jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif",
    webp: "image/webp", avif: "image/avif", bmp: "image/bmp", apng: "image/apng", svg: "image/svg+xml",
    mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime", m4v: "video/mp4", "3gp": "video/3gpp", mkv: "video/x-matroska",
    mp3: "audio/mpeg", ogg: "audio/ogg", wav: "audio/wav", flac: "audio/flac", m4a: "audio/mp4", aac: "audio/aac", opus: "audio/opus",
    pdf: "application/pdf", txt: "text/plain", json: "application/json", zip: "application/zip"
};

const VIDEO_EXTS = new Set(["mp4", "mov", "webm", "m4v", "3gp", "mkv"]);
const IMAGE_EXTS = new Set(["jpg", "jpeg", "png", "gif", "webp", "avif", "bmp", "apng"]);
const AUDIO_EXTS = new Set(["mp3", "ogg", "wav", "flac", "m4a", "aac", "opus"]);

export function isEncryptedAttachment(a: Pick<MessageAttachment, "filename"> | null | undefined): boolean {
    return isEncryptedFilename(a?.filename);
}

export function cleanDisplayFilename(filename: string): string {
    if (filename.includes(".enc.")) return filename.replace(".enc.", ".");
    if (filename.endsWith(".enc")) return filename.slice(0, -4) || "file";
    return filename;
}

function extOf(filename: string): string {
    const clean = cleanDisplayFilename(filename);
    const dot = clean.lastIndexOf(".");
    return dot > 0 ? clean.slice(dot + 1).toLowerCase() : "";
}

export function classifyAttachment(filename: string): { kind: MediaKind; mime: string; } {
    const ext = extOf(filename);
    const mime = EXT_TO_MIME[ext] ?? "application/octet-stream";
    if (IMAGE_EXTS.has(ext)) return { kind: "image", mime };
    if (VIDEO_EXTS.has(ext)) return { kind: "video", mime };
    if (AUDIO_EXTS.has(ext)) return { kind: "audio", mime };
    return { kind: "file", mime };
}

export function baseUrl(url: string): string {
    const q = url.indexOf("?");
    return q >= 0 ? url.slice(0, q) : url;
}

const cache = new Map<string, MediaState>();
const inflight = new Map<string, { channelId: string; }>();
const listeners = new Map<string, Set<() => void>>();
const globalListeners = new Set<() => void>();
let globalEpoch = 0;
let userEpoch = 0;

function notifyKey(key: string): void {
    const set = listeners.get(key);
    if (set) for (const fn of set) fn();
}

function setEntry(key: string, entry: MediaState): void {
    const prev = cache.get(key);
    if (prev?.blobUrl && prev.blobUrl !== entry.blobUrl) {
        try { URL.revokeObjectURL(prev.blobUrl); } catch {}
    }
    cache.delete(key);
    cache.set(key, entry);
    if (cache.size > MAX_CACHE_ENTRIES) {
        for (const k of cache.keys()) {
            if (cache.size <= MAX_CACHE_ENTRIES) break;
            if (listeners.has(k)) continue;
            const oldest = cache.get(k);
            if (oldest?.blobUrl) {
                try { URL.revokeObjectURL(oldest.blobUrl); } catch {}
            }
            cache.delete(k);
        }
    }
    notifyKey(key);
}

export function getMediaState(url: string): MediaState | undefined {
    return cache.get(baseUrl(url));
}

export function subscribeMedia(url: string, fn: () => void): () => void {
    const key = baseUrl(url);
    let set = listeners.get(key);
    if (!set) {
        set = new Set();
        listeners.set(key, set);
    }
    set.add(fn);
    globalListeners.add(fn);
    return () => {
        set!.delete(fn);
        if (set!.size === 0) listeners.delete(key);
        globalListeners.delete(fn);
    };
}

export function clearMediaCache(clearAll = false): void {
    if (clearAll) {
        globalEpoch++;
        for (const entry of cache.values()) {
            if (entry.blobUrl) { try { URL.revokeObjectURL(entry.blobUrl); } catch {} }
        }
        cache.clear();
        inflight.clear();
        terminateFileWorker();
    } else {
        userEpoch++;
        for (const [k, entry] of cache) {
            if (isForced(entry.channelId)) continue;
            if (entry.blobUrl) { try { URL.revokeObjectURL(entry.blobUrl); } catch {} }
            cache.delete(k);
        }
        for (const [k, rec] of inflight) {
            if (!isForced(rec.channelId)) inflight.delete(k);
        }
    }
    for (const fn of globalListeners) fn();
}

export function requestDecryptAttachment(
    attachment: MessageAttachment,
    channelId: string,
    senderId: string
): void {
    const key = baseUrl(attachment.url);
    if (inflight.has(key)) return;
    const { kind, mime } = classifyAttachment(attachment.filename);

    const maxLabel = `File exceeds ${Math.round(MAX_DECRYPT_BYTES / (1024 * 1024))} MiB limit`;
    if (typeof attachment.size === "number" && attachment.size > MAX_DECRYPT_BYTES) {
        setEntry(key, { status: "too_large", channelId, kind, mime, error: maxLabel });
        return;
    }

    const forced = isForced(channelId);
    const gEpoch = globalEpoch;
    const uEpoch = userEpoch;
    const isStale = () => gEpoch !== globalEpoch || (!forced && uEpoch !== userEpoch);
    setEntry(key, { status: "loading", channelId, kind, mime });

    const inflightEntry = { channelId };
    inflight.set(key, inflightEntry);

    void (async () => {
        try {
            let master = getEffectiveKey(channelId);
            if (!master && forced) {
                master = await prepare(channelId);
                if (isStale()) return;
            }
            if (!master) {
                setEntry(key, forced
                    ? { status: "failed", channelId, kind, mime, error: "Forced channel key derivation failed" }
                    : { status: "locked", channelId, kind, mime });
                return;
            }

            const resp = await fetch(attachment.url);
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
            const cl = Number(resp.headers.get("content-length"));
            if (Number.isFinite(cl) && cl > MAX_DECRYPT_BYTES) {
                try { await resp.body?.cancel(); } catch {}
                setEntry(key, { status: "too_large", channelId, kind, mime, error: maxLabel });
                return;
            }

            let blob: Blob;
            if (resp.body && typeof resp.body.getReader === "function") {
                const blobParts: Blob[] = [];
                let batch: BlobPart[] = [];
                let batchBytes = 0;
                const flushBatch = () => {
                    if (batch.length === 0) return;
                    blobParts.push(new Blob(batch));
                    batch = [];
                    batchBytes = 0;
                };
                const status = await decryptStream(
                    resp.body.getReader(),
                    master,
                    channelId,
                    senderId,
                    chunk => {
                        batch.push(chunk as BlobPart);
                        batchBytes += chunk.byteLength;
                        if (batchBytes >= STREAM_BLOB_BATCH_BYTES) flushBatch();
                    },
                    MAX_DECRYPT_BYTES,
                    isStale
                );
                if (status === "cancelled" || isStale()) return;
                if (status === "too_large") {
                    setEntry(key, { status: "too_large", channelId, kind, mime, error: maxLabel });
                    return;
                }
                if (status !== "ok") {
                    setEntry(key, { status: "failed", channelId, kind, mime, error: "Decryption failed (wrong key or tampered)" });
                    return;
                }
                flushBatch();
                blob = new Blob(blobParts, { type: mime });
            } else {
                const wire = new Uint8Array(await resp.arrayBuffer());
                if (isStale()) return;
                if (wire.length > MAX_DECRYPT_BYTES) {
                    setEntry(key, { status: "too_large", channelId, kind, mime, error: maxLabel });
                    return;
                }
                const plain = await decryptFileBytes(wire, master, channelId, senderId);
                if (isStale()) return;
                if (!plain) {
                    setEntry(key, { status: "failed", channelId, kind, mime, error: "Decryption failed (wrong key or tampered)" });
                    return;
                }
                blob = new Blob([plain as BlobPart], { type: mime });
            }
            const blobUrl = URL.createObjectURL(blob);
            if (isStale()) {
                try { URL.revokeObjectURL(blobUrl); } catch {}
                return;
            }
            setEntry(key, { status: "ready", channelId, blobUrl, kind, mime });
        } catch (err) {
            if (isStale()) return;
            setEntry(key, { status: "failed", channelId, kind, mime, error: String(err instanceof Error ? err.message : err) });
        } finally {
            if (inflight.get(key) === inflightEntry) inflight.delete(key);
        }
    })();
}

export async function probeImageDimensions(file: File): Promise<{ width: number; height: number; } | null> {
    if (typeof createImageBitmap === "function") {
        try {
            const bmp = await createImageBitmap(file);
            const dims = { width: bmp.width, height: bmp.height };
            bmp.close();
            return dims.width > 0 && dims.height > 0 ? dims : null;
        } catch {}
    }
    if (typeof Image === "undefined" || typeof URL === "undefined") return null;
    const url = URL.createObjectURL(file);
    try {
        return await new Promise(resolve => {
            const img = new Image();
            img.onload = () => resolve(img.naturalWidth > 0 && img.naturalHeight > 0 ? { width: img.naturalWidth, height: img.naturalHeight } : null);
            img.onerror = () => resolve(null);
            img.src = url;
        });
    } finally {
        try { URL.revokeObjectURL(url); } catch {}
    }
}

export async function probeVideoDimensions(file: File): Promise<{ width: number; height: number; } | null> {
    if (typeof document === "undefined" || typeof URL === "undefined") return null;
    const url = URL.createObjectURL(file);
    const video = document.createElement("video");
    video.preload = "metadata";
    video.muted = true;
    try {
        return await new Promise(resolve => {
            let done = false;
            const finish = (dims: { width: number; height: number; } | null) => {
                if (done) return;
                done = true;
                clearTimeout(timer);
                video.removeAttribute("src");
                try { video.load(); } catch {}
                resolve(dims);
            };
            const timer = setTimeout(() => finish(null), 2000);
            video.onloadedmetadata = () => finish(
                video.videoWidth > 0 && video.videoHeight > 0
                    ? { width: video.videoWidth, height: video.videoHeight }
                    : null
            );
            video.onerror = () => finish(null);
            video.src = url;
        });
    } finally {
        try { URL.revokeObjectURL(url); } catch {}
    }
}

const pendingEncryptions = new WeakMap<CloudUpload, Promise<void>>();
const uploadDimensions = new WeakMap<CloudUpload, { width: number; height: number; }>();

export function getUploadDimensions(upload: CloudUpload): { width: number; height: number; } | null {
    return uploadDimensions.get(upload) ?? null;
}

export async function encryptSingleUpload(upload: CloudUpload): Promise<void> {
    if (!upload || (upload as any)[ENCRYPTED_UPLOAD_MARK]) return;
    const inflight = pendingEncryptions.get(upload);
    if (inflight) return inflight;

    const channelId = upload.channelId;
    if (!channelId || !shouldEncryptChannel(channelId)) return;

    const task = (async () => {
        const senderId = UserStore.getCurrentUser()?.id;
        if (!senderId) {
            showToast({ text: "Could not resolve user ID — upload cancelled", variant: "critical" });
            throw new Error("AegiresE2EE: missing senderId");
        }

        let key = isForced(channelId) ? keyFor(channelId) : getUserKey();
        if (!key && isForced(channelId)) {
            showToast({ text: "Deriving forced channel key..." });
            key = await prepare(channelId);
        }
        if (!key) {
            showToast({ text: "E2EE key unavailable — upload cancelled", variant: "critical" });
            throw new Error("AegiresE2EE: missing key");
        }

        const file = upload.item?.file;
        if (!file) {
            showToast({ text: "Cannot encrypt non-file upload — cancelled", variant: "critical" });
            throw new Error("AegiresE2EE: missing upload file");
        }

        // If Discord already pre-uploaded plaintext (e.g. lock toggled ON after picking file), wipe it first
        if (upload.status && upload.status !== "NOT_STARTED") {
            try { upload.cancel(); } catch {}
            try { await upload.delete(); } catch {}
            upload.status = "NOT_STARTED";
            upload.uploadedFilename = "";
            upload.responseUrl = "";
            upload.loaded = 0;
        }

        if (upload.isImage || (file.type && file.type.startsWith("image/"))) {
            const dims = await probeImageDimensions(file);
            if (dims) uploadDimensions.set(upload, dims);
        } else if (upload.isVideo || (file.type && file.type.startsWith("video/"))) {
            const dims = await probeVideoDimensions(file);
            if (dims) uploadDimensions.set(upload, dims);
        }

        const preset = getSelectedPreset();
        const blobParts: Blob[] = [];
        let batch: BlobPart[] = [];
        let batchBytes = 0;
        const flushBatch = async () => {
            if (batch.length === 0) return;
            blobParts.push(new Blob(batch));
            batch = [];
            batchBytes = 0;
            await new Promise(r => setTimeout(r, 0));
        };
        let readOff = 0;
        const fileReader: ByteStreamReader = {
            async read() {
                if (readOff >= file.size) return { done: true };
                const end = Math.min(readOff + STREAM_BLOB_BATCH_BYTES, file.size);
                const buf = await file.slice(readOff, end).arrayBuffer();
                readOff = end;
                return { done: false, value: new Uint8Array(buf) };
            }
        };
        const ok = await encryptStream(
            fileReader,
            key,
            preset,
            channelId,
            senderId,
            async chunk => {
                batch.push(chunk as BlobPart);
                batchBytes += chunk.byteLength;
                if (batchBytes >= STREAM_BLOB_BATCH_BYTES) await flushBatch();
            }
        );
        if (!ok) {
            showToast({ text: "File encryption failed — upload cancelled", variant: "critical" });
            throw new Error("AegiresE2EE: file encryption failed");
        }
        await flushBatch();

        const origName = upload.filename || file.name || "file";
        const origMime = upload.mimeType || file.type || "application/octet-stream";
        const encName = addEncSuffix(randomFor(origName, origMime));
        const encFile = new File(blobParts, encName, { type: "application/octet-stream" });

        upload.item.file = encFile;
        upload.filename = encName;
        upload.mimeType = "application/octet-stream";
        upload.currentSize = encFile.size;
        upload.preCompressionSize = encFile.size;
        upload.isImage = false;
        upload.isVideo = false;
        (upload as any)[ENCRYPTED_UPLOAD_MARK] = true;
    })();

    pendingEncryptions.set(upload, task);
    try {
        await task;
    } finally {
        pendingEncryptions.delete(upload);
    }
}

export async function encryptUploads(uploads: CloudUpload[]): Promise<void> {
    if (!Array.isArray(uploads) || uploads.length === 0) return;
    for (const upload of uploads) {
        await encryptSingleUpload(upload);
    }
}
