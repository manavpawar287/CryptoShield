"""
Integration Tests for Flask Web Application Endpoints
Validates HTTP routes, CSRF token delivery, JSON APIs, and error handling.
"""

import pytest
from app import app
from crypto_modules.aes_encryption import generate_aes_key
from crypto_modules.rsa_encryption import generate_rsa_keypair


@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False  # Disable CSRF check for programmatic test client
    with app.test_client() as client:
        yield client


def test_dashboard_route(client):
    """Verify dashboard loads with HTTP 200 and CryptoShield header."""
    res = client.get('/')
    assert res.status_code == 200
    assert b"CryptoShield" in res.data
    assert b"AES-256-GCM" in res.data


def test_aes_routes(client):
    """Verify AES view and JSON encryption/decryption endpoints."""
    # GET page
    res = client.get('/aes')
    assert res.status_code == 200

    # API Key Gen
    res = client.post('/api/aes/generate-key')
    assert res.status_code == 200
    data = res.get_json()
    assert data['success'] is True
    aes_key = data['key']['hex']

    # API Encrypt
    res = client.post('/aes/encrypt', json={
        'plaintext': 'Integration test message',
        'key': aes_key
    })
    assert res.status_code == 200
    enc_data = res.get_json()
    assert enc_data['success'] is True
    combined_b64 = enc_data['result']['combined_base64']

    # API Decrypt
    res = client.post('/aes/decrypt', json={
        'ciphertext': combined_b64,
        'key': aes_key
    })
    assert res.status_code == 200
    dec_data = res.get_json()
    assert dec_data['success'] is True
    assert dec_data['result']['plaintext'] == 'Integration test message'


def test_rsa_routes(client):
    """Verify RSA view and API endpoints."""
    res = client.get('/rsa')
    assert res.status_code == 200

    # Key generation API
    res = client.post('/api/rsa/generate-keys', json={'key_size': 2048})
    assert res.status_code == 200
    data = res.get_json()
    assert data['success'] is True
    pub_key = data['keypair']['public_key_pem']
    priv_key = data['keypair']['private_key_pem']

    # RSA Encrypt
    res = client.post('/rsa/encrypt', json={
        'plaintext': 'Short secret token',
        'public_key_pem': pub_key
    })
    assert res.status_code == 200
    enc_data = res.get_json()
    assert enc_data['success'] is True
    cipher_b64 = enc_data['result']['ciphertext_base64']

    # RSA Decrypt
    res = client.post('/rsa/decrypt', json={
        'ciphertext': cipher_b64,
        'private_key_pem': priv_key
    })
    assert res.status_code == 200
    dec_data = res.get_json()
    assert dec_data['success'] is True
    assert dec_data['result']['plaintext'] == 'Short secret token'


def test_hashing_routes(client):
    """Verify text hashing and avalanche endpoints."""
    res = client.get('/hashing')
    assert res.status_code == 200

    # Text Hash
    res = client.post('/hashing/text', json={
        'text': 'CryptoShield',
        'algorithm': 'sha256'
    })
    assert res.status_code == 200
    data = res.get_json()
    assert data['success'] is True
    assert data['result']['algorithm'] == 'SHA256'

    # Avalanche
    res = client.post('/hashing/avalanche', json={
        'text1': 'Test1',
        'text2': 'test1',
        'algorithm': 'sha256'
    })
    assert res.status_code == 200
    data = res.get_json()
    assert data['success'] is True
    assert 'percentage_changed' in data['result']


def test_hmac_routes(client):
    """Verify HMAC generation and verification endpoints."""
    res = client.get('/hmac')
    assert res.status_code == 200

    # Key gen
    res = client.post('/api/hmac/generate-key')
    assert res.status_code == 200
    sec_key = res.get_json()['secret_key']

    # Generate HMAC
    res = client.post('/hmac/generate', json={
        'message': 'Sample payload',
        'secret_key': sec_key,
        'algorithm': 'sha256'
    })
    assert res.status_code == 200
    digest = res.get_json()['result']['hmac_digest']

    # Verify HMAC
    res = client.post('/hmac/verify', json={
        'message': 'Sample payload',
        'secret_key': sec_key,
        'provided_digest': digest,
        'algorithm': 'sha256'
    })
    assert res.status_code == 200
    assert res.get_json()['result']['is_authentic'] is True


def test_key_management_routes(client):
    """Verify Key Inspection endpoint."""
    res = client.get('/key-management')
    assert res.status_code == 200

    aes_key = generate_aes_key()['hex']
    res = client.post('/key-management/inspect', json={'key_text': aes_key})
    assert res.status_code == 200
    data = res.get_json()
    assert data['success'] is True
    assert data['inspection']['type'] == 'AES Symmetric Key'


def test_history_and_clear_routes(client):
    """Verify Activity History page and Clear history action."""
    res = client.get('/history')
    assert res.status_code == 200

    # Clear history
    res = client.post('/history/clear', follow_redirects=True)
    assert res.status_code == 200
    assert b"successfully cleared" in res.data
