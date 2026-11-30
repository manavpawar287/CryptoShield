"""
Database Manager for CryptoShield
Handles SQLite operation history logging using parameterized queries.
Strictly adheres to security guidelines: NO plaintext, keys, or passwords logged.
"""

from .db_manager import (
    init_db,
    log_operation,
    get_history,
    get_stats,
    clear_history
)
