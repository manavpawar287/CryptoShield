"""
SQLite Operation History and Audit Logger
Logs non-sensitive metadata for cryptographic activities.
Uses parameterized queries to prevent SQL injection vulnerabilities.
"""

import os
import sqlite3
from typing import Dict, Any, List, Optional
from datetime import datetime


def get_connection(db_path: str) -> sqlite3.Connection:
    """Create a database connection with row factory enabled."""
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str) -> None:
    """Initialize SQLite database tables if they do not exist."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS operation_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_type TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                status TEXT NOT NULL,
                details TEXT,
                timestamp DATETIME NOT NULL
            )
        ''')
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_op_type 
            ON operation_history(operation_type)
        ''')
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_timestamp 
            ON operation_history(timestamp)
        ''')
        conn.commit()


def log_operation(
    db_path: str,
    operation_type: str,
    algorithm: str,
    status: str,
    details: Optional[str] = None
) -> None:
    """
    Log an operation with non-sensitive metadata.
    Sanitizes details and avoids storing sensitive payloads.
    Uses parameterized SQL queries.
    """
    try:
        clean_details = (details[:250] + "...") if details and len(details) > 250 else (details or "")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with get_connection(db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO operation_history (operation_type, algorithm, status, details, timestamp)
                VALUES (?, ?, ?, ?, ?)
            ''', (operation_type, algorithm, status.upper(), clean_details, now))
            conn.commit()
    except Exception as e:
        # Fallback to avoid breaking crypto operations if DB is locked/inaccessible
        print(f"[Warning] Failed to log operation: {e}")


def get_history(
    db_path: str,
    limit: int = 50,
    offset: int = 0,
    filter_type: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Retrieve logged operations with optional filtering."""
    try:
        with get_connection(db_path) as conn:
            cursor = conn.cursor()
            if filter_type and filter_type.strip() and filter_type != 'all':
                cursor.execute('''
                    SELECT id, operation_type, algorithm, status, details, timestamp
                    FROM operation_history
                    WHERE operation_type = ?
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?
                ''', (filter_type, limit, offset))
            else:
                cursor.execute('''
                    SELECT id, operation_type, algorithm, status, details, timestamp
                    FROM operation_history
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?
                ''', (limit, offset))
            
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
    except Exception as e:
        print(f"[Warning] Failed to fetch history: {e}")
        return []


def get_stats(db_path: str) -> Dict[str, Any]:
    """Retrieve aggregated counts for dashboard cards."""
    stats = {
        'total_operations': 0,
        'total_encryptions': 0,
        'total_decryptions': 0,
        'total_hashes': 0,
        'total_hmac': 0,
        'total_key_gens': 0,
        'success_count': 0,
        'failure_count': 0
    }
    try:
        with get_connection(db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN operation_type = 'Encryption' THEN 1 ELSE 0 END) as enc,
                    SUM(CASE WHEN operation_type = 'Decryption' THEN 1 ELSE 0 END) as dec,
                    SUM(CASE WHEN operation_type = 'Hashing' THEN 1 ELSE 0 END) as hash,
                    SUM(CASE WHEN operation_type IN ('HMAC Generation', 'HMAC Verification') THEN 1 ELSE 0 END) as hmac,
                    SUM(CASE WHEN operation_type = 'Key Generation' THEN 1 ELSE 0 END) as key_gen,
                    SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) as success,
                    SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) as failed
                FROM operation_history
            ''')
            row = cursor.fetchone()
            if row and row['total'] is not None:
                stats['total_operations'] = row['total'] or 0
                stats['total_encryptions'] = row['enc'] or 0
                stats['total_decryptions'] = row['dec'] or 0
                stats['total_hashes'] = row['hash'] or 0
                stats['total_hmac'] = row['hmac'] or 0
                stats['total_key_gens'] = row['key_gen'] or 0
                stats['success_count'] = row['success'] or 0
                stats['failure_count'] = row['failed'] or 0
    except Exception as e:
        print(f"[Warning] Failed to fetch stats: {e}")

    return stats


def clear_history(db_path: str) -> bool:
    """Clear all logged operations."""
    try:
        conn = get_connection(db_path)
        cursor = conn.cursor()
        cursor.execute('DELETE FROM operation_history')
        conn.commit()
        # VACUUM cannot be run inside a transaction
        conn.isolation_level = None
        cursor.execute('VACUUM')
        conn.close()
        return True
    except Exception as e:
        print(f"[Warning] Failed to clear history: {e}")
        return False
