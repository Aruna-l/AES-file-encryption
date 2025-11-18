from __future__ import annotations

import os
import tempfile
import time
import uuid
from io import BytesIO

from flask import (Flask, flash, redirect, render_template, request,
                   send_file, url_for)
from werkzeug.utils import secure_filename

from crypto_utils import decrypt_file, encrypt_file, is_encrypted_file

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('AES_FILE_PROTECTOR_SECRET', 'change_me')
app.config['UPLOAD_FOLDER'] = os.path.join(tempfile.gettempdir(), 'aes_file_protector_uploads')
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024  # 32 MB uploads

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

PENDING_DOWNLOADS: dict[str, dict[str, object]] = {}
DOWNLOAD_TTL_SECONDS = 15 * 60  # 15 minutes


def cleanup_file(path: str) -> None:
    """Remove a file if it exists."""
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def purge_expired_downloads() -> None:
    """Remove stale download artifacts from disk."""
    now = time.time()
    expired_tokens = [token for token, meta in PENDING_DOWNLOADS.items()
                      if now - meta['created_at'] > DOWNLOAD_TTL_SECONDS]
    for token in expired_tokens:
        cleanup_file(PENDING_DOWNLOADS[token]['path'])
        PENDING_DOWNLOADS.pop(token, None)


@app.route('/', methods=['GET', 'POST'])
def index():
    purge_expired_downloads()

    download_token = request.args.get('token')
    download_info = None
    if download_token and download_token in PENDING_DOWNLOADS:
        meta = PENDING_DOWNLOADS[download_token]
        download_info = {
            'token': download_token,
            'filename': meta['download_name'],
        }

    if request.method == 'POST':
        uploaded_file = request.files.get('file')
        password = request.form.get('password', '').strip()
        action = request.form.get('action')

        if not uploaded_file or uploaded_file.filename == '':
            flash('Please choose a file to protect.', 'danger')
            return redirect(url_for('index'))

        if not password:
            flash('Password is required.', 'danger')
            return redirect(url_for('index'))

        if action not in {'encrypt', 'decrypt'}:
            flash('Unknown action requested.', 'danger')
            return redirect(url_for('index'))

        original_name = secure_filename(uploaded_file.filename) or 'uploaded_file'
        temp_input_name = f"{uuid.uuid4().hex}_{original_name}"
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], temp_input_name)
        uploaded_file.save(input_path)

        detection = is_encrypted_file(input_path)

        if action == 'encrypt' and detection:
            cleanup_file(input_path)
            flash('This file already looks encrypted. Try decrypting it.', 'warning')
            return redirect(url_for('index'))

        if action == 'decrypt' and not detection:
            cleanup_file(input_path)
            flash('This file does not appear to be encrypted or is malformed.', 'warning')
            return redirect(url_for('index'))

        try:
            if action == 'encrypt':
                output_path = encrypt_file(input_path, password)
                download_name = f"{original_name}.aes"
                flash('File encrypted successfully.', 'success')
            else:
                output_path = decrypt_file(input_path, password)
                download_name = 'decrypted.txt'  # Always use decrypted.txt as the download name
                flash('File decrypted successfully.', 'success')
        except ValueError as exc:
            cleanup_file(input_path)
            flash(str(exc), 'danger')
            return redirect(url_for('index'))
        except Exception as exc:
            cleanup_file(input_path)
            flash(f'Unexpected error: {exc}', 'danger')
            return redirect(url_for('index'))
        finally:
            cleanup_file(input_path)

        token = uuid.uuid4().hex
        PENDING_DOWNLOADS[token] = {
            'path': output_path,
            'download_name': download_name,
            'created_at': time.time(),
        }

        return redirect(url_for('index', token=token))

    return render_template('index.html', download_info=download_info)


@app.route('/download/<token>')
def download_file(token: str):
    purge_expired_downloads()
    meta = PENDING_DOWNLOADS.pop(token, None)

    if not meta:
        flash('Download expired or invalid.', 'danger')
        return redirect(url_for('index'))

    path = meta['path']
    download_name = meta['download_name']

    if not os.path.exists(path):
        flash('File is no longer available for download.', 'danger')
        return redirect(url_for('index'))

    with open(path, 'rb') as f:
        data = f.read()

    cleanup_file(path)

    mem_file = BytesIO(data)
    mem_file.seek(0)
    return send_file(
        mem_file,
        as_attachment=True,
        download_name=download_name,
        mimetype='application/octet-stream'
    )


if __name__ == '__main__':
    app.run(debug=True)
