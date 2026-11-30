/**
 * CryptoShield - Client-side Interactive Cryptographic Controller
 * Handles Copy-to-Clipboard, Key Generation via AJAX, File Upload Handling,
 * Dynamic Avalanche Effect calculations, and Tampering Demonstrations.
 */

// Helper to get CSRF Token from meta tag or input
function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) return meta.getAttribute('content');
    const input = document.querySelector('input[name="csrf_token"]');
    if (input) return input.value;
    return '';
}

// Global Toast Notification Helper
function showToast(message, type = 'info') {
    const toastContainer = document.getElementById('toastContainer');
    if (!toastContainer) return;

    const toastId = 'toast_' + Date.now();
    let borderClass = 'border-info';
    let iconClass = 'bi-info-circle text-info';

    if (type === 'success') {
        borderClass = 'border-success';
        iconClass = 'bi-check-circle text-success';
    } else if (type === 'danger' || type === 'error') {
        borderClass = 'border-danger';
        iconClass = 'bi-exclamation-triangle text-danger';
    } else if (type === 'warning') {
        borderClass = 'border-warning';
        iconClass = 'bi-shield-exclamation text-warning';
    }

    const toastHtml = `
        <div id="${toastId}" class="toast align-items-center text-white bg-dark border ${borderClass} mb-2" role="alert" aria-live="assertive" aria-atomic="true">
            <div class="d-flex">
                <div class="toast-body d-flex align-items-center gap-2">
                    <i class="bi ${iconClass} fs-5"></i>
                    <span>${message}</span>
                </div>
                <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>
            </div>
        </div>
    `;

    toastContainer.insertAdjacentHTML('beforeend', toastHtml);
    const toastElement = document.getElementById(toastId);
    if (window.bootstrap && window.bootstrap.Toast) {
        const bsToast = new bootstrap.Toast(toastElement, { delay: 3500 });
        bsToast.show();
        toastElement.addEventListener('hidden.bs.toast', () => toastElement.remove());
    }
}

// Copy-to-Clipboard Helper
function copyToClipboard(textOrElementId, customMsg = 'Copied to clipboard!') {
    let textToCopy = '';
    const el = document.getElementById(textOrElementId);
    if (el) {
        textToCopy = el.value || el.innerText || el.textContent;
    } else {
        textToCopy = textOrElementId;
    }

    if (!textToCopy) {
        showToast('Nothing to copy.', 'warning');
        return;
    }

    navigator.clipboard.writeText(textToCopy.trim()).then(() => {
        showToast(customMsg, 'success');
    }).catch(err => {
        // Fallback for older browsers
        const textarea = document.createElement('textarea');
        textarea.value = textToCopy;
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
        showToast(customMsg, 'success');
    });
}

// Client-side Download Trigger
function downloadTextAsFile(contentOrElementId, filename) {
    let content = '';
    const el = document.getElementById(contentOrElementId);
    if (el) {
        content = el.value || el.innerText || el.textContent;
    } else {
        content = contentOrElementId;
    }

    if (!content) {
        showToast('No content available to download.', 'warning');
        return;
    }

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || 'download.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${filename}`, 'info');
}

// ==========================================================================
// AES Key Generation
// ==========================================================================
async function generateAesKey(targetInputId) {
    try {
        const res = await fetch('/api/aes/generate-key', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': getCsrfToken()
            }
        });
        const data = await res.json();
        if (data.success && data.key) {
            const input = document.getElementById(targetInputId);
            if (input) {
                input.value = data.key.hex;
            }
            showToast('Generated 256-bit secure AES key (Hex).', 'success');
        } else {
            showToast('Key generation failed: ' + (data.error || 'Unknown error'), 'danger');
        }
    } catch (e) {
        showToast('Network error generating key: ' + e, 'danger');
    }
}

// ==========================================================================
// RSA Key Generation
// ==========================================================================
async function generateRsaKeys(pubId, privId, keySize = 2048) {
    const btn = event ? event.target.closest('button') : null;
    let oldBtnHtml = '';
    if (btn) {
        oldBtnHtml = btn.innerHTML;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Generating 2048-bit Keypair...';
        btn.disabled = true;
    }

    try {
        const res = await fetch('/api/rsa/generate-keys', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': getCsrfToken()
            },
            body: JSON.stringify({ key_size: keySize })
        });
        const data = await res.json();
        if (data.success && data.keypair) {
            const pubInput = document.getElementById(pubId);
            const privInput = document.getElementById(privId);
            if (pubInput) pubInput.value = data.keypair.public_key_pem;
            if (privInput) privInput.value = data.keypair.private_key_pem;
            showToast('Generated RSA-2048 Public & Private Keypair!', 'success');
        } else {
            showToast('RSA Key generation failed: ' + (data.error || 'Unknown error'), 'danger');
        }
    } catch (e) {
        showToast('Network error during RSA key generation: ' + e, 'danger');
    } finally {
        if (btn) {
            btn.innerHTML = oldBtnHtml;
            btn.disabled = false;
        }
    }
}

// ==========================================================================
// HMAC Secret Key Generation
// ==========================================================================
async function generateHmacKey(targetInputId) {
    try {
        const res = await fetch('/api/hmac/generate-key', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': getCsrfToken()
            }
        });
        const data = await res.json();
        if (data.success && data.secret_key) {
            const input = document.getElementById(targetInputId);
            if (input) input.value = data.secret_key;
            showToast('Generated 256-bit HMAC secret key.', 'success');
        }
    } catch (e) {
        showToast('Failed to generate HMAC key: ' + e, 'danger');
    }
}

// ==========================================================================
// Tampering Simulation Helpers (Educational)
// ==========================================================================
function tamperCiphertext(targetInputId) {
    const input = document.getElementById(targetInputId);
    if (!input || !input.value.trim()) {
        showToast('Ciphertext field is empty. Encrypt something first!', 'warning');
        return;
    }

    let val = input.value.trim();
    // Invert the last character
    const lastChar = val.slice(-1);
    const replacement = (lastChar === 'A' || lastChar === 'a') ? 'B' : 'A';
    input.value = val.slice(0, -1) + replacement;
    showToast('Altered 1 character in ciphertext. Now test Decryption!', 'warning');
}

function tamperMessage(targetInputId) {
    const input = document.getElementById(targetInputId);
    if (!input || !input.value.trim()) {
        showToast('Message field is empty.', 'warning');
        return;
    }
    input.value = input.value + ' [TAMPERED]';
    showToast('Modified message content! Verify to observe integrity failure.', 'warning');
}

// ==========================================================================
// Dynamic Avalanche Effect Live Calculator
// ==========================================================================
async function calculateLiveAvalanche() {
    const t1 = document.getElementById('avalancheText1');
    const t2 = document.getElementById('avalancheText2');
    const alg = document.getElementById('avalancheAlg');
    const resultBox = document.getElementById('avalancheResults');

    if (!t1 || !t2 || !resultBox) return;

    try {
        const res = await fetch('/hashing/avalanche', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': getCsrfToken()
            },
            body: JSON.stringify({
                text1: t1.value,
                text2: t2.value,
                algorithm: alg ? alg.value : 'sha256'
            })
        });

        const data = await res.json();
        if (data.success && data.result) {
            const r = data.result;
            document.getElementById('hash1Display').innerText = r.hash1_hex;
            document.getElementById('hash2Display').innerText = r.hash2_hex;
            document.getElementById('diffBitsDisplay').innerText = `${r.different_bits} / ${r.bit_length} bits (${r.percentage_changed}%)`;
            
            const bar = document.getElementById('avalancheProgressBar');
            if (bar) {
                bar.style.width = r.percentage_changed + '%';
                bar.innerText = r.percentage_changed + '%';
            }
            resultBox.classList.remove('d-none');
        }
    } catch (e) {
        console.error('Avalanche calculation error:', e);
    }
}

// ==========================================================================
// Setup drag-and-drop for file upload areas
// ==========================================================================
document.addEventListener('DOMContentLoaded', () => {
    // Setup file drag and drop UI enhancements
    document.querySelectorAll('.upload-zone').forEach(zone => {
        const fileInput = zone.querySelector('input[type="file"]');
        const fileNameDisplay = zone.querySelector('.file-name-display');

        zone.addEventListener('click', (e) => {
            if (e.target !== fileInput) fileInput.click();
        });

        fileInput.addEventListener('change', () => {
            if (fileInput.files.length > 0 && fileNameDisplay) {
                fileNameDisplay.innerText = `Selected: ${fileInput.files[0].name} (${(fileInput.files[0].size / 1024).toFixed(1)} KB)`;
                fileNameDisplay.classList.remove('text-muted');
                fileNameDisplay.classList.add('text-info', 'fw-bold');
            }
        });

        zone.addEventListener('dragover', (e) => {
            e.preventDefault();
            zone.classList.add('dragover');
        });

        zone.addEventListener('dragleave', () => {
            zone.classList.remove('dragover');
        });

        zone.addEventListener('drop', (e) => {
            e.preventDefault();
            zone.classList.remove('dragover');
            if (e.dataTransfer.files.length > 0) {
                fileInput.files = e.dataTransfer.files;
                if (fileNameDisplay) {
                    fileNameDisplay.innerText = `Selected: ${e.dataTransfer.files[0].name} (${(e.dataTransfer.files[0].size / 1024).toFixed(1)} KB)`;
                    fileNameDisplay.classList.remove('text-muted');
                    fileNameDisplay.classList.add('text-info', 'fw-bold');
                }
            }
        });
    });

    // Mobile sidebar toggle handler
    const sidebarToggler = document.getElementById('sidebarToggler');
    const sidebar = document.getElementById('sidebar');
    if (sidebarToggler && sidebar) {
        sidebarToggler.addEventListener('click', () => {
            sidebar.classList.toggle('show');
        });
    }

    // Auto-update character & byte count for RSA inputs
    const rsaPlaintext = document.getElementById('rsaPlaintextInput');
    const rsaByteCounter = document.getElementById('rsaByteCounter');
    if (rsaPlaintext && rsaByteCounter) {
        const updateCount = () => {
            const bytes = new TextEncoder().encode(rsaPlaintext.value).length;
            rsaByteCounter.innerText = `${bytes} / 190 bytes (RSA-OAEP-2048 Limit)`;
            if (bytes > 190) {
                rsaByteCounter.className = 'text-danger fw-bold';
            } else {
                rsaByteCounter.className = 'text-muted';
            }
        };
        rsaPlaintext.addEventListener('input', updateCount);
        updateCount();
    }
});
