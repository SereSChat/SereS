"use strict";
// Reads a QR code with the camera, e.g. on a phone that is the main device in
// the browser: it scans the code a new device shows when it wants to be linked.
// Uses the browser's BarcodeDetector where there is one (Chrome on Android);
// elsewhere (Safari, Firefox) the bundled jsQR decoder (jsqr.js, Apache-2.0),
// which is only loaded when the scanner opens.
const SeresQRScan = (() => {
    const t = SeresI18n.t;
    const JSQR_SRC = "jsqr.js?v=2026121402";
    let jsqrLoading = null;
    function loadJsQr() {
        if (window.jsQR)
            return Promise.resolve();
        if (!jsqrLoading) {
            jsqrLoading = new Promise((resolve, reject) => {
                const script = document.createElement("script");
                script.src = JSQR_SRC;
                script.onload = () => resolve();
                script.onerror = () => {
                    jsqrLoading = null;
                    reject(new Error("jsQR not loaded"));
                };
                document.head.appendChild(script);
            });
        }
        return jsqrLoading;
    }
    async function makeDecoder() {
        const Detector = window.BarcodeDetector;
        if (Detector) {
            try {
                const formats = Detector.getSupportedFormats ? await Detector.getSupportedFormats() : ["qr_code"];
                if (formats.includes("qr_code")) {
                    const detector = new Detector({ formats: ["qr_code"] });
                    return async (video) => {
                        const codes = await detector.detect(video).catch(() => []);
                        return codes.length ? String(codes[0].rawValue || "") || null : null;
                    };
                }
            }
            catch {
                // Fall back to jsQR below.
            }
        }
        await loadJsQr();
        return async (video, canvas) => {
            const width = video.videoWidth;
            const height = video.videoHeight;
            if (!width || !height)
                return null;
            // Smaller frames decode faster and still hold a phone-sized QR code.
            const scale = Math.min(1, 720 / Math.max(width, height));
            canvas.width = Math.round(width * scale);
            canvas.height = Math.round(height * scale);
            const context = canvas.getContext("2d", { willReadFrequently: true });
            if (!context)
                return null;
            context.drawImage(video, 0, 0, canvas.width, canvas.height);
            const image = context.getImageData(0, 0, canvas.width, canvas.height);
            const result = window.jsQR(image.data, image.width, image.height, { inversionAttempts: "dontInvert" });
            return result && result.data ? String(result.data) : null;
        };
    }
    function el(tag, className, text) {
        const element = document.createElement(tag);
        if (className)
            element.className = className;
        if (text !== undefined)
            element.textContent = text;
        return element;
    }
    /** Whether this browser can use a camera at all. */
    function available() {
        return !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
    }
    /**
     * Opens the camera in a full-screen sheet and resolves with the text of the
     * first QR code it reads, or null when closed. Errors are shown in the sheet.
     */
    function scan(title, hintText) {
        return new Promise((resolve) => {
            let stream = null;
            let done = false;
            let timer = 0;
            const overlay = el("div", "modal-overlay qr-scan-overlay");
            const box = el("div", "modal-box qr-scan-box");
            const heading = el("h3", undefined, title || t("scan.title"));
            const hint = el("p", "qr-scan-hint", hintText || t("scan.hint"));
            const frame = el("div", "qr-scan-frame");
            const video = el("video", "qr-scan-video");
            video.setAttribute("playsinline", "");
            video.setAttribute("autoplay", "");
            video.muted = true;
            const target = el("div", "qr-scan-target");
            frame.append(video, target);
            const status = el("p", "modal-warning qr-scan-status");
            status.setAttribute("role", "status");
            const cancel = el("button", "modal-btn cancel-btn", t("common.cancel"));
            cancel.type = "button";
            const actions = el("div", "modal-buttons");
            actions.appendChild(cancel);
            box.append(heading, hint, frame, status, actions);
            overlay.appendChild(box);
            if (document.body.classList.contains("bright-body"))
                overlay.classList.add("bright-modal-overlay");
            document.body.appendChild(overlay);
            const canvas = document.createElement("canvas");
            function finish(value) {
                if (done)
                    return;
                done = true;
                window.clearTimeout(timer);
                if (stream)
                    stream.getTracks().forEach((track) => track.stop());
                video.srcObject = null;
                overlay.remove();
                document.removeEventListener("keydown", onKey);
                resolve(value);
            }
            function onKey(event) {
                if (event.key === "Escape")
                    finish(null);
            }
            cancel.addEventListener("click", () => finish(null));
            overlay.addEventListener("click", (event) => {
                if (event.target === overlay)
                    finish(null);
            });
            document.addEventListener("keydown", onKey);
            (async () => {
                if (!available()) {
                    status.textContent = t("scan.noCamera");
                    return;
                }
                let decode;
                try {
                    [stream, decode] = await Promise.all([
                        navigator.mediaDevices.getUserMedia({
                            video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
                            audio: false,
                        }),
                        makeDecoder(),
                    ]);
                }
                catch (error) {
                    const name = error?.name || "";
                    status.textContent = name === "NotAllowedError" || name === "SecurityError" ? t("scan.denied") : t("scan.noCamera");
                    return;
                }
                if (done) {
                    stream.getTracks().forEach((track) => track.stop());
                    return;
                }
                video.srcObject = stream;
                await video.play().catch(() => { });
                const tick = async () => {
                    if (done)
                        return;
                    const text = await decode(video, canvas).catch(() => null);
                    if (text) {
                        finish(text);
                        return;
                    }
                    timer = window.setTimeout(tick, 180);
                };
                tick();
            })();
        });
    }
    return { scan, available };
})();
