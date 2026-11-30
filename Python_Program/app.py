"""
CryptoShield - Web Application Core
Flask web server orchestrating cryptography modules, database audit logs,
REST/AJAX endpoints, file streaming, and responsive cybersecurity templates.
"""

import os
import io
import json
import uuid
import tempfile
from datetime import datetime
from flask import (
    Flask, render_template, request, jsonify, redirect, url_for,
    flash, send_file, after_this_request, abort
)
from flask_wtf.csrf import CSRFProtect, generate_csrf
from werkzeug.utils import secure_filename

from config import Config
from database.db_manager import (
    init_db, log_operation, get_history, get_stats, clear_history
)
from crypto_modules import (
    generate_aes_key, parse_aes_key, encrypt_aes_gcm, decrypt_aes_gcm,
    generate_rsa_keypair, encrypt_rsa_oaep, decrypt_rsa_oaep,
    hybrid_encrypt, hybrid_decrypt,
    hash_text, hash_file, avalanche_analysis,
    generate_hmac_key, compute_hmac, verify_hmac,
    encrypt_file, decrypt_file,
    inspect_key, generate_key_bundle,
    get_openssl_commands, check_openssl_installed
)

app = Flask(__name__)
app.config.from_object(Config)

# Enable CSRF Protection
csrf = CSRFProtect(app)

# Ensure upload/download directories and database directory exist
for folder in [app.config['UPLOAD_FOLDER'], app.config['DOWNLOAD_FOLDER'], os.path.dirname(app.config['DATABASE_PATH'])]:
    os.makedirs(folder, exist_ok=True)

# Initialize database
init_db(app.config['DATABASE_PATH'])


@app.context_processor
def inject_global_data():
    """Make CSRF token and application metadata globally available to templates."""
    return {
        'app_name': 'CryptoShield',
        'current_year': datetime.now().year,
        'csrf_token': generate_csrf
    }


# ============================================================================
# Dashboard & Navigation Routes
# ============================================================================

@app.route('/')
def dashboard():
    """Main dashboard displaying live operational statistics, quick links, and intro."""
    stats = get_stats(app.config['DATABASE_PATH'])
    recent_activity = get_history(app.config['DATABASE_PATH'], limit=8)
    
    algorithms = [
        {'name': 'AES-256-GCM', 'category': 'Symmetric Encryption', 'status': 'NIST Standard', 'icon': 'bi-shield-lock'},
        {'name': 'RSA-2048-OAEP', 'category': 'Asymmetric Public-Key', 'status': 'FIPS Compliant', 'icon': 'bi-key'},
        {'name': 'SHA-256', 'category': 'Cryptographic Hash', 'status': 'One-Way Digest', 'icon': 'bi-hash'},
        {'name': 'SHA-512', 'category': 'Cryptographic Hash', 'status': 'High Security', 'icon': 'bi-diagram-3'},
        {'name': 'HMAC-SHA256', 'category': 'Message Authentication', 'status': 'Constant-Time Verif.', 'icon': 'bi-fingerprint'},
        {'name': 'Hybrid Cryptography', 'category': 'RSA + AES Envelope', 'status': 'High Performance', 'icon': 'bi-layers'}
    ]

    return render_template(
        'dashboard.html',
        stats=stats,
        recent_activity=recent_activity,
        algorithms=algorithms
    )


# ============================================================================
# AES-256-GCM Module Routes
# ============================================================================

@app.route('/aes', methods=['GET'])
def aes_page():
    """Render AES-256-GCM management and encryption/decryption studio."""
    return render_template('aes.html')


@app.route('/api/aes/generate-key', methods=['POST'])
def api_aes_generate_key():
    """Generate a random 256-bit AES key and return both Hex and Base64."""
    key_info = generate_aes_key()
    log_operation(
        app.config['DATABASE_PATH'],
        operation_type='Key Generation',
        algorithm='AES-256',
        status='SUCCESS',
        details='Generated new 256-bit random AES key.'
    )
    return jsonify({'success': True, 'key': key_info})


@app.route('/aes/encrypt', methods=['POST'])
def handle_aes_encrypt():
    """Encrypt plaintext using AES-256-GCM."""
    try:
        data = request.get_json(silent=True) or request.form
        plaintext = data.get('plaintext', '').strip()
        key_input = data.get('key', '').strip()
        associated_data = data.get('associated_data', '').strip() or None

        if not key_input:
            key_dict = generate_aes_key()
            key_input = key_dict['hex']

        result = encrypt_aes_gcm(plaintext, key_input, associated_data)
        
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='AES-256-GCM',
            status='SUCCESS',
            details=f"Encrypted {result['plaintext_length']} bytes of plaintext with AES-256-GCM."
        )

        if request.is_json:
            return jsonify({'success': True, 'result': result})
        return render_template('aes.html', enc_result=result, active_tab='encrypt')

    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='AES-256-GCM',
            status='FAILED',
            details=f"Encryption error: {str(e)[:150]}"
        )
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"AES Encryption failed: {e}", "danger")
        return redirect(url_for('aes_page'))


@app.route('/aes/decrypt', methods=['POST'])
def handle_aes_decrypt():
    """Decrypt ciphertext using AES-256-GCM."""
    try:
        data = request.get_json(silent=True) or request.form
        ciphertext_input = data.get('ciphertext', '').strip()
        key_input = data.get('key', '').strip()
        nonce_hex = data.get('nonce_hex', '').strip() or None
        tag_hex = data.get('tag_hex', '').strip() or None
        associated_data = data.get('associated_data', '').strip() or None

        result = decrypt_aes_gcm(
            ciphertext_input=ciphertext_input,
            key_input=key_input,
            nonce_hex=nonce_hex,
            tag_hex=tag_hex,
            associated_data=associated_data
        )

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='AES-256-GCM',
            status='SUCCESS',
            details="Successfully decrypted ciphertext and verified GCM authentication tag."
        )

        if request.is_json:
            return jsonify({'success': True, 'result': result})
        return render_template('aes.html', dec_result=result, active_tab='decrypt')

    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='AES-256-GCM',
            status='FAILED',
            details=f"Decryption failure: {str(e)[:150]}"
        )
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"AES Decryption error: {e}", "danger")
        return redirect(url_for('aes_page'))


# ============================================================================
# RSA-2048 Module Routes
# ============================================================================

@app.route('/rsa', methods=['GET'])
def rsa_page():
    """Render RSA-2048 Studio."""
    return render_template('rsa.html')


@app.route('/api/rsa/generate-keys', methods=['POST'])
def api_rsa_generate_keys():
    """Generate 2048-bit RSA keypair."""
    try:
        data = request.get_json(silent=True) or {}
        key_size = int(data.get('key_size', 2048))
        keypair = generate_rsa_keypair(key_size)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Key Generation',
            algorithm=f'RSA-{key_size}',
            status='SUCCESS',
            details=f"Generated {key_size}-bit RSA keypair with e=65537."
        )
        return jsonify({'success': True, 'keypair': keypair})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 400


@app.route('/rsa/encrypt', methods=['POST'])
def handle_rsa_encrypt():
    """Encrypt message with RSA-OAEP."""
    try:
        data = request.get_json(silent=True) or request.form
        plaintext = data.get('plaintext', '').strip()
        public_key_pem = data.get('public_key_pem', '').strip()

        result = encrypt_rsa_oaep(plaintext, public_key_pem)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='RSA-2048-OAEP',
            status='SUCCESS',
            details=f"Encrypted {result['plaintext_length_bytes']} bytes using RSA-OAEP-SHA256."
        )

        if request.is_json:
            return jsonify({'success': True, 'result': result})
        return render_template('rsa.html', enc_result=result, active_tab='encrypt')

    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='RSA-2048-OAEP',
            status='FAILED',
            details=f"RSA Encryption failure: {str(e)[:150]}"
        )
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"RSA Encryption error: {e}", "danger")
        return redirect(url_for('rsa_page'))


@app.route('/rsa/decrypt', methods=['POST'])
def handle_rsa_decrypt():
    """Decrypt message with RSA-OAEP."""
    try:
        data = request.get_json(silent=True) or request.form
        ciphertext_b64 = data.get('ciphertext', '').strip()
        private_key_pem = data.get('private_key_pem', '').strip()

        result = decrypt_rsa_oaep(ciphertext_b64, private_key_pem)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='RSA-2048-OAEP',
            status='SUCCESS',
            details="Successfully decrypted ciphertext using RSA private key."
        )

        if request.is_json:
            return jsonify({'success': True, 'result': result})
        return render_template('rsa.html', dec_result=result, active_tab='decrypt')

    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='RSA-2048-OAEP',
            status='FAILED',
            details=f"RSA Decryption error: {str(e)[:150]}"
        )
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"RSA Decryption error: {e}", "danger")
        return redirect(url_for('rsa_page'))


@app.route('/rsa/hybrid-encrypt', methods=['POST'])
def handle_hybrid_encrypt():
    """Encrypt arbitrary sized payload using Hybrid Cryptography (RSA + AES)."""
    try:
        data = request.get_json(silent=True) or request.form
        plaintext = data.get('plaintext', '').strip()
        public_key_pem = data.get('public_key_pem', '').strip()

        result = hybrid_encrypt(plaintext, public_key_pem)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='Hybrid (RSA-2048 + AES-256-GCM)',
            status='SUCCESS',
            details=f"Encrypted {result['plaintext_bytes']} bytes using Hybrid envelope."
        )

        return jsonify({'success': True, 'result': result})
    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='Hybrid',
            status='FAILED',
            details=f"Hybrid encryption error: {str(e)[:150]}"
        )
        return jsonify({'success': False, 'error': str(e)}), 400


@app.route('/rsa/hybrid-decrypt', methods=['POST'])
def handle_hybrid_decrypt():
    """Decrypt hybrid envelope using RSA private key."""
    try:
        data = request.get_json(silent=True) or request.form
        envelope_b64 = data.get('envelope_b64', '').strip()
        private_key_pem = data.get('private_key_pem', '').strip()

        result = hybrid_decrypt(envelope_b64, private_key_pem)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='Hybrid (RSA-2048 + AES-256-GCM)',
            status='SUCCESS',
            details="Successfully unpacked and decrypted Hybrid Envelope."
        )

        return jsonify({'success': True, 'result': result})
    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='Hybrid',
            status='FAILED',
            details=f"Hybrid decryption error: {str(e)[:150]}"
        )
        return jsonify({'success': False, 'error': str(e)}), 400


# ============================================================================
# SHA Hashing Module Routes
# ============================================================================

@app.route('/hashing', methods=['GET'])
def hashing_page():
    """Render Cryptographic Hashing Studio."""
    return render_template('hashing.html')


@app.route('/hashing/text', methods=['POST'])
def handle_hash_text():
    """Compute text hash."""
    try:
        data = request.get_json(silent=True) or request.form
        text = data.get('text', '')
        algorithm = data.get('algorithm', 'sha256').strip().lower()

        result = hash_text(text, algorithm)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Hashing',
            algorithm=result['algorithm'],
            status='SUCCESS',
            details=f"Computed {result['algorithm']} for text of length {result['input_length']} chars."
        )

        if request.is_json:
            return jsonify({'success': True, 'result': result})
        return render_template('hashing.html', hash_result=result)

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"Hashing error: {e}", "danger")
        return redirect(url_for('hashing_page'))


@app.route('/hashing/file', methods=['POST'])
def handle_hash_file():
    """Compute file hash."""
    try:
        if 'file' not in request.files:
            return jsonify({'success': False, 'error': 'No file uploaded.'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'success': False, 'error': 'No selected file.'}), 400

        algorithm = request.form.get('algorithm', 'sha256').strip().lower()
        result = hash_file(file.stream, algorithm)
        result['filename'] = secure_filename(file.filename)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Hashing',
            algorithm=result['algorithm'],
            status='SUCCESS',
            details=f"Calculated {result['algorithm']} for file '{result['filename']}' ({result['file_size_bytes']} bytes)."
        )

        return jsonify({'success': True, 'result': result})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 400


@app.route('/hashing/avalanche', methods=['POST'])
def handle_avalanche_analysis():
    """Demonstrate the Avalanche Effect."""
    try:
        data = request.get_json(silent=True) or request.form
        text1 = data.get('text1', 'CryptoShield')
        text2 = data.get('text2', 'cryptoshield')
        algorithm = data.get('algorithm', 'sha256').strip().lower()

        result = avalanche_analysis(text1, text2, algorithm)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Hashing',
            algorithm=f"Avalanche-{result['algorithm']}",
            status='SUCCESS',
            details=f"Avalanche test: {result['percentage_changed']}% of bits flipped."
        )

        return jsonify({'success': True, 'result': result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 400


# ============================================================================
# HMAC Authentication Module Routes
# ============================================================================

@app.route('/hmac', methods=['GET'])
def hmac_page():
    """Render HMAC-SHA256 Studio."""
    return render_template('hmac.html')


@app.route('/api/hmac/generate-key', methods=['POST'])
def api_hmac_generate_key():
    """Generate secret key for HMAC."""
    key = generate_hmac_key()
    return jsonify({'success': True, 'secret_key': key})


@app.route('/hmac/generate', methods=['POST'])
def handle_hmac_generate():
    """Compute HMAC digest."""
    try:
        data = request.get_json(silent=True) or request.form
        message = data.get('message', '').strip()
        secret_key = data.get('secret_key', '').strip()
        algorithm = data.get('algorithm', 'sha256').strip().lower()

        result = compute_hmac(message, secret_key, algorithm)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='HMAC Generation',
            algorithm=result['algorithm'],
            status='SUCCESS',
            details=f"Generated {result['algorithm']} digest for message."
        )

        if request.is_json:
            return jsonify({'success': True, 'result': result})
        return render_template('hmac.html', hmac_result=result)

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"HMAC generation error: {e}", "danger")
        return redirect(url_for('hmac_page'))


@app.route('/hmac/verify', methods=['POST'])
def handle_hmac_verify():
    """Verify HMAC digest using constant-time comparison."""
    try:
        data = request.get_json(silent=True) or request.form
        message = data.get('message', '').strip()
        secret_key = data.get('secret_key', '').strip()
        provided_digest = data.get('provided_digest', '').strip()
        algorithm = data.get('algorithm', 'sha256').strip().lower()

        result = verify_hmac(message, secret_key, provided_digest, algorithm)

        status_flag = 'SUCCESS' if result['is_authentic'] else 'FAILED'
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='HMAC Verification',
            algorithm=result['algorithm'],
            status=status_flag,
            details=f"Verification verdict: {result['verdict']}."
        )

        if request.is_json:
            return jsonify({'success': True, 'result': result})
        return render_template('hmac.html', verify_result=result)

    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"HMAC verification error: {e}", "danger")
        return redirect(url_for('hmac_page'))


# ============================================================================
# File Security Module Routes
# ============================================================================

@app.route('/file-security', methods=['GET'])
def file_security_page():
    """Render File Security Suite."""
    return render_template('file_security.html')


@app.route('/file-security/encrypt', methods=['POST'])
def handle_file_encrypt():
    """Encrypt uploaded file using AES-256-GCM and trigger download."""
    try:
        if 'file' not in request.files:
            flash("No file was uploaded.", "warning")
            return redirect(url_for('file_security_page'))

        file = request.files['file']
        if file.filename == '':
            flash("No selected file.", "warning")
            return redirect(url_for('file_security_page'))

        key_input = request.form.get('key', '').strip()
        if not key_input:
            key_dict = generate_aes_key()
            key_input = key_dict['hex']

        original_filename = secure_filename(file.filename) or "document.bin"
        temp_input = tempfile.NamedTemporaryFile(delete=False, dir=app.config['UPLOAD_FOLDER'])
        file.save(temp_input.name)
        temp_input.close()

        output_filename = f"{original_filename}.csh.enc"
        temp_output_path = os.path.join(app.config['DOWNLOAD_FOLDER'], f"{uuid.uuid4().hex}_{output_filename}")

        enc_meta = encrypt_file(
            input_file_path_or_stream=temp_input.name,
            output_encrypted_path=temp_output_path,
            key_input=key_input,
            original_filename=original_filename
        )

        # Remove raw plaintext temporary upload
        if os.path.exists(temp_input.name):
            os.remove(temp_input.name)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='AES-256-GCM (File)',
            status='SUCCESS',
            details=f"Encrypted file '{original_filename}' ({enc_meta['original_size_bytes']} bytes)."
        )

        @after_this_request
        def cleanup(response):
            try:
                if os.path.exists(temp_output_path):
                    os.remove(temp_output_path)
            except Exception:
                pass
            return response

        return send_file(
            temp_output_path,
            as_attachment=True,
            download_name=output_filename,
            mimetype='application/octet-stream'
        )

    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Encryption',
            algorithm='AES-256-GCM (File)',
            status='FAILED',
            details=f"File encryption failure: {str(e)[:150]}"
        )
        flash(f"File encryption failed: {e}", "danger")
        return redirect(url_for('file_security_page'))


@app.route('/file-security/decrypt', methods=['POST'])
def handle_file_decrypt():
    """Decrypt uploaded .csh.enc file and restore original file."""
    try:
        if 'file' not in request.files:
            flash("No file was uploaded.", "warning")
            return redirect(url_for('file_security_page'))

        file = request.files['file']
        if file.filename == '':
            flash("No selected file.", "warning")
            return redirect(url_for('file_security_page'))

        key_input = request.form.get('key', '').strip()
        if not key_input:
            flash("AES-256 Key is required for file decryption.", "danger")
            return redirect(url_for('file_security_page'))

        temp_input = tempfile.NamedTemporaryFile(delete=False, dir=app.config['UPLOAD_FOLDER'])
        file.save(temp_input.name)
        temp_input.close()

        dec_dir = os.path.join(app.config['DOWNLOAD_FOLDER'], uuid.uuid4().hex)
        os.makedirs(dec_dir, exist_ok=True)

        dec_meta = decrypt_file(
            encrypted_file_path_or_stream=temp_input.name,
            output_dir=dec_dir,
            key_input=key_input
        )

        if os.path.exists(temp_input.name):
            os.remove(temp_input.name)

        decrypted_file_path = dec_meta['decrypted_path']
        restored_name = dec_meta['original_filename']

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='AES-256-GCM (File)',
            status='SUCCESS',
            details=f"Successfully decrypted and verified file '{restored_name}'."
        )

        @after_this_request
        def cleanup(response):
            try:
                if os.path.exists(decrypted_file_path):
                    os.remove(decrypted_file_path)
                if os.path.exists(dec_dir):
                    os.rmdir(dec_dir)
            except Exception:
                pass
            return response

        return send_file(
            decrypted_file_path,
            as_attachment=True,
            download_name=restored_name
        )

    except Exception as e:
        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Decryption',
            algorithm='AES-256-GCM (File)',
            status='FAILED',
            details=f"File decryption failure: {str(e)[:150]}"
        )
        flash(f"File decryption failed: {e}", "danger")
        return redirect(url_for('file_security_page'))


# ============================================================================
# Key Management Module Routes
# ============================================================================

@app.route('/key-management', methods=['GET'])
def key_management_page():
    """Render Key Management Center."""
    return render_template('key_management.html')


@app.route('/key-management/inspect', methods=['POST'])
def handle_inspect_key():
    """Inspect and validate format and strength of supplied key."""
    try:
        data = request.get_json(silent=True) or request.form
        key_text = data.get('key_text', '').strip()
        inspection = inspect_key(key_text)

        log_operation(
            app.config['DATABASE_PATH'],
            operation_type='Key Inspection',
            algorithm=inspection.get('type', 'Unknown'),
            status='SUCCESS' if inspection.get('valid') else 'FAILED',
            details=f"Inspected key: {inspection.get('type', 'Invalid')}"
        )

        if request.is_json:
            return jsonify({'success': True, 'inspection': inspection})
        return render_template('key_management.html', inspection=inspection)
    except Exception as e:
        if request.is_json:
            return jsonify({'success': False, 'error': str(e)}), 400
        flash(f"Key inspection error: {e}", "danger")
        return redirect(url_for('key_management_page'))


@app.route('/key-management/generate-bundle', methods=['POST'])
def handle_generate_bundle():
    """Generate a complete cryptographic starter key bundle."""
    bundle = generate_key_bundle()
    log_operation(
        app.config['DATABASE_PATH'],
        operation_type='Key Generation',
        algorithm='Cryptographic Bundle',
        status='SUCCESS',
        details="Generated comprehensive key bundle (AES-256, RSA-2048, HMAC)."
    )
    return jsonify({'success': True, 'bundle': bundle})


@app.route('/key-management/download', methods=['POST'])
def handle_key_download():
    """Download key as a text or PEM file."""
    content = request.form.get('content', '')
    filename = secure_filename(request.form.get('filename', 'cryptoshield_key.txt'))
    
    mem_file = io.BytesIO()
    mem_file.write(content.encode('utf-8'))
    mem_file.seek(0)
    
    return send_file(
        mem_file,
        as_attachment=True,
        download_name=filename,
        mimetype='text/plain'
    )


# ============================================================================
# Educational Center & OpenSSL Routes
# ============================================================================

@app.route('/education', methods=['GET'])
def education_page():
    """Render Educational Learning Section."""
    return render_template('education.html')


@app.route('/openssl', methods=['GET'])
def openssl_page():
    """Render OpenSSL Integration and Comparison Section."""
    cli_status = check_openssl_installed()
    commands = get_openssl_commands()
    return render_template('openssl.html', cli_status=cli_status, commands=commands)


# ============================================================================
# Activity History Routes
# ============================================================================

@app.route('/history', methods=['GET'])
def history_page():
    """Render operation audit logs with filtering and search."""
    filter_type = request.args.get('filter', 'all')
    history_records = get_history(app.config['DATABASE_PATH'], limit=100, filter_type=filter_type)
    stats = get_stats(app.config['DATABASE_PATH'])
    return render_template('history.html', records=history_records, stats=stats, current_filter=filter_type)


@app.route('/history/clear', methods=['POST'])
def handle_clear_history():
    """Clear activity history logs."""
    success = clear_history(app.config['DATABASE_PATH'])
    if success:
        flash("Operational history logs have been successfully cleared.", "info")
    else:
        flash("Failed to clear operational history logs.", "danger")
    return redirect(url_for('history_page'))


# ============================================================================
# Error Handlers
# ============================================================================

@app.errorhandler(400)
def bad_request_error(e):
    return render_template('error.html', code=400, title="Bad Request", message=str(e)), 400

@app.errorhandler(404)
def not_found_error(e):
    return render_template('error.html', code=404, title="Page Not Found", message="The requested cryptographic resource or page could not be located."), 404

@app.errorhandler(413)
def file_too_large(e):
    return render_template('error.html', code=413, title="File Too Large", message="Uploaded file exceeds the maximum 32 MB limit."), 413

@app.errorhandler(500)
def internal_error(e):
    return render_template('error.html', code=500, title="Internal Server Error", message="An unexpected error occurred during cryptographic processing."), 500


if __name__ == '__main__':
    # Running locally in development mode
    app.run(host='127.0.0.1', port=5000, debug=True)
