import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    """Base configuration for CryptoShield."""
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_SECRET_KEY = os.environ.get('WTF_CSRF_SECRET_KEY') or secrets.token_hex(32)
    
    # Database
    DATABASE_PATH = os.path.join(BASE_DIR, 'database', 'crypto_history.db')
    
    # Upload and Download storage
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    DOWNLOAD_FOLDER = os.path.join(BASE_DIR, 'downloads')
    
    # File limits (32 MB)
    MAX_CONTENT_LENGTH = 32 * 1024 * 1024
    
    # Supported file extensions
    ALLOWED_EXTENSIONS = {
        'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'svg',
        'docx', 'xlsx', 'pptx', 'csv', 'json', 'xml',
        'zip', 'tar', 'gz', 'mp3', 'wav', 'mp4', 'bin', 'enc'
    }
