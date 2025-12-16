
def vulnerable_sql_injection(user_id):
    """CWE-89: SQL Injection"""
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    
    # VULNERABLE: Direct string concatenation
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    
    # VULNERABLE: String formatting
    query2 = "SELECT * FROM users WHERE name = '%s'" % user_id
    cursor.execute(query2)
    
    # VULNERABLE: f-string formatting
    username = request.args.get('username')
    query3 = f"SELECT * FROM accounts WHERE username = '{username}'"
    cursor.execute(query3)
    
    return cursor.fetchall()

def vulnerable_sql_injection_order_by(sort_column):
    """CWE-89: SQL Injection in ORDER BY"""
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    
    # VULNERABLE: Unvalidated column name in ORDER BY
    query = f"SELECT * FROM products ORDER BY {sort_column}"
    cursor.execute(query)
    
    return cursor.fetchall()

# ============================================================================
# 2. COMMAND INJECTION VULNERABILITIES
# ============================================================================

import os
import subprocess
from pathlib import Path


def vulnerable_command_injection(filename):
    """Secure replacement for the original function.

    The original implementation was vulnerable to OS command injection (CWE-78)
    by interpolating `filename` into shell commands.

    This version:
      - Avoids invoking a shell (no os.system/os.popen/shell=True/sh -c).
      - Treats `filename` as a path and validates it.
      - Uses safe subprocess argument lists when needed.

    Returns:
        str: A directory listing line for the file (similar to `ls -la &lt;file>` output)
             to preserve the original function's intent of returning a string.
    """

    # FIX: Normalize and validate the path.
    # Convert to Path safely; reject NUL bytes and non-string-like inputs.
    if filename is None:
        raise ValueError("filename must not be None")

    # Ensure it's a string/path-like and does not contain NUL (common injection vector in some APIs).
    filename_str = os.fspath(filename)
    if "\x00" in filename_str:
        raise ValueError("filename contains NUL byte")

    p = Path(filename_str).expanduser()

    # FIX: Basic existence check; adjust policy as needed (e.g., allow non-existent paths).
    if not p.exists():
        raise FileNotFoundError(f"Path does not exist: {p}")

    # FIX: Avoid shelling out for `cat`/`ls`/`grep`.
    # Read file content directly instead of `cat`.
    # (We don't return it to preserve original behavior, but this demonstrates safe replacement.)
    if p.is_file():
        # Read in a bounded way to reduce DoS risk from huge files.
        # Adjust limit based on application needs.
        max_bytes = 2 * 1024 * 1024  # 2 MiB
        with p.open("rb") as f:
            _ = f.read(max_bytes)

    # Replace `echo {filename}` with safe printing/logging behavior.
    # Here we simply compute the string; caller can log it.
    _echo_value = str(p)

    # Replace `ls -la {filename}` with Python stat-based info.
    st = p.stat()
    # A minimal, stable representation (not a perfect `ls -la` clone).
    result = (
        f"path={p} size={st.st_size} mode={oct(st.st_mode)} "
        f"uid={st.st_uid} gid={st.st_gid} mtime={int(st.st_mtime)}"
    )

    # Replace `grep pattern {filename}` with safe subprocess usage OR pure Python.
    # We'll do pure Python search for the literal substring 'pattern' to avoid regex surprises.
    if p.is_file():
        try:
            with p.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if "pattern" in line:
                        break
        except OSError:
            # If file can't be read, keep behavior non-fatal unless your app requires strictness.
            pass

    # If you truly need external grep, do it safely like this (kept as reference):
    # subprocess.run(["grep", "--", "pattern", str(p)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    return result


def vulnerable_eval_injection(user_input):
    """CWE-95: Eval Injection"""
    # VULNERABLE: Direct eval of user input
    result = eval(user_input)
    
    # VULNERABLE: exec with user input
    exec(f"value = {user_input}")
    
    return result