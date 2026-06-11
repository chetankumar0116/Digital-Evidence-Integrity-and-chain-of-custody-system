# Digital-Evidence-Integrity-and-chain-of-custody-system
Forensic Analysis Framework for cyber crime  investigation
import os
import hashlib
import blake3
import sqlite3
import datetime
import psutil
import socket
from fpdf import FPDF
import tkinter as tk
from tkinter import filedialog


# =========================================================
# DATABASE
# =========================================================

DB_NAME = "forensic_evidence.db"


def get_connection():
    return sqlite3.connect(DB_NAME, timeout=10)


def create_database():

    conn = get_connection()
    cursor = conn.cursor()

    # Evidence Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT,
        filepath TEXT,
        sha256 TEXT,
        blake3 TEXT
    )
    """)

    # Chain of Custody Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS chain_of_custody (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT,
        action TEXT,
        investigator TEXT,
        device TEXT,
        timestamp TEXT
    )
    """)

    # Auto Upgrade Existing Database
    cursor.execute("PRAGMA table_info(chain_of_custody)")
    columns = [col[1] for col in cursor.fetchall()]

    if "device" not in columns:
        try:
            cursor.execute(
                "ALTER TABLE chain_of_custody ADD COLUMN device TEXT"
            )
        except:
            pass

    conn.commit()
    conn.close()


# =========================================================
# HASH GENERATION
# =========================================================

def generate_hash(file_path):

    sha256 = hashlib.sha256()
    blake3_hash = blake3.blake3()

    with open(file_path, "rb") as file:

        while True:

            chunk = file.read(8192)

            if not chunk:
                break

            sha256.update(chunk)
            blake3_hash.update(chunk)

    return sha256.hexdigest(), blake3_hash.hexdigest()


# =========================================================
# STORE EVIDENCE
# =========================================================

def store_evidence(file_path, sha256_hash, blake3_hash):

    conn = get_connection()
    cursor = conn.cursor()

    filename = os.path.basename(file_path)

    cursor.execute("""
    INSERT INTO evidence
    (filename, filepath, sha256, blake3)
    VALUES (?, ?, ?, ?)
    """, (
        filename,
        file_path,
        sha256_hash,
        blake3_hash
    ))

    conn.commit()
    conn.close()


# =========================================================
# CHAIN OF CUSTODY
# =========================================================

def log_action(filename, action, investigator="Admin"):

    conn = get_connection()
    cursor = conn.cursor()

    device = socket.gethostname()

    timestamp = str(datetime.datetime.now())

    cursor.execute("""
    INSERT INTO chain_of_custody
    (filename, action, investigator, device, timestamp)
    VALUES (?, ?, ?, ?, ?)
    """, (
        filename,
        action,
        investigator,
        device,
        timestamp
    ))

    conn.commit()
    conn.close()


# =========================================================
# OUTPUT LOGGER
# =========================================================

def log_output(message, tag="info"):

    output_box.insert(tk.END, message + "\n", tag)

    output_box.see(tk.END)


# =========================================================
# FILE METADATA
# =========================================================

def extract_metadata(file_path):

    stat = os.stat(file_path)

    return {

        "Created":
            datetime.datetime.fromtimestamp(stat.st_ctime),

        "Modified":
            datetime.datetime.fromtimestamp(stat.st_mtime),

        "Accessed":
            datetime.datetime.fromtimestamp(stat.st_atime),

        "File Size":
            f"{stat.st_size} bytes",

        "File Type":
            os.path.splitext(file_path)[1]
    }


# =========================================================
# MEMORY CAPTURE
# =========================================================

def capture_memory():

    mem = psutil.virtual_memory()

    return {

        "Total RAM":
            f"{round(mem.total / (1024**3), 2)} GB",

        "Used RAM":
            f"{round(mem.used / (1024**3), 2)} GB",

        "Available RAM":
            f"{round(mem.available / (1024**3), 2)} GB"
    }


# =========================================================
# REPORT GENERATION
# =========================================================

def generate_report(
    filename,
    sha256_hash,
    blake3_hash,
    metadata,
    memory
):

    report_name = report_entry.get().strip()

    if report_name == "":
        report_name = "forensic_report"

    timestamp = datetime.datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    final_name = f"{report_name}_{timestamp}.pdf"

    pdf = FPDF()

    pdf.add_page()

    pdf.set_font("Arial", size=12)

    pdf.cell(
        200,
        10,
        txt="Digital Forensic Report",
        ln=True
    )

    pdf.ln(5)

    pdf.cell(
        200,
        10,
        txt=f"File: {filename}",
        ln=True
    )

    pdf.multi_cell(
        0,
        10,
        txt=f"SHA256: {sha256_hash}"
    )

    pdf.multi_cell(
        0,
        10,
        txt=f"BLAKE3: {blake3_hash}"
    )

    pdf.ln(5)

    pdf.cell(
        200,
        10,
        txt="Metadata:",
        ln=True
    )

    for key, value in metadata.items():

        pdf.multi_cell(
            0,
            10,
            txt=f"{key}: {value}"
        )

    pdf.ln(5)

    pdf.cell(
        200,
        10,
        txt="Memory Information:",
        ln=True
    )

    for key, value in memory.items():

        pdf.multi_cell(
            0,
            10,
            txt=f"{key}: {value}"
        )

    pdf.output(final_name)

    log_action(filename, "Report Generated")

    log_output(
        f"[✔] Report Generated: {final_name}",
        "success"
    )


# =========================================================
# VERIFY EVIDENCE
# =========================================================

def verify_evidence():

    file_path = filedialog.askopenfilename()

    if not file_path:
        return

    filename = os.path.basename(file_path)

    log_output(
        f"Verifying: {filename}",
        "info"
    )

    # Generate current hashes
    current_sha256, current_blake3 = generate_hash(
        file_path
    )

    conn = get_connection()

    cursor = conn.cursor()

    # -------------------------------------------------
    # STEP 1 → SEARCH USING ORIGINAL FILE PATH
    # -------------------------------------------------

    cursor.execute("""
    SELECT sha256, blake3, filepath, filename
    FROM evidence
    WHERE filepath=?
    """, (file_path,))

    record = cursor.fetchone()

    # -------------------------------------------------
    # STEP 2 → IF PATH CHANGED, SEARCH USING HASHES
    # (Detect Renamed / Moved Files)
    # -------------------------------------------------

    renamed_or_moved = False

    if not record:

        cursor.execute("""
        SELECT sha256, blake3, filepath, filename
        FROM evidence
        WHERE sha256=? OR blake3=?
        """, (
            current_sha256,
            current_blake3
        ))

        record = cursor.fetchone()

        if record:
            renamed_or_moved = True

    conn.close()

    # -------------------------------------------------
    # CASE 1 → FILE NOT REGISTERED
    # -------------------------------------------------

    if not record:

        log_output(
            "[⚠] File is NOT registered in evidence database",
            "warning"
        )

        log_action(
            filename,
            "Unknown File Verification Attempt"
        )

        return

    stored_sha256, stored_blake3, original_path, original_filename = record

    # -------------------------------------------------
    # CASE 2 → INTEGRITY VERIFIED
    # -------------------------------------------------

    if (
        stored_sha256 == current_sha256 and
        stored_blake3 == current_blake3
    ):

        log_output(
            "[✔] Integrity Verified Successfully",
            "success"
        )

        # Detect renamed or moved file
        if renamed_or_moved:

            log_output(
                "[ℹ] File was renamed or moved",
                "info"
            )

            log_output(
                f"Original Path: {original_path}",
                "info"
            )

            log_action(
                filename,
                "Verified (Renamed/Moved File)"
            )

        else:

            log_output(
                f"Original Path: {original_path}",
                "info"
            )

            log_action(
                filename,
                "Integrity Verified"
            )

    # -------------------------------------------------
    # CASE 3 → TAMPERING DETECTED
    # -------------------------------------------------

    else:

        log_output(
            "[⚠] Evidence Tampering Detected",
            "warning"
        )

        log_output(
            f"Original Path: {original_path}",
            "info"
        )

        log_action(
            filename,
            "Tampering Detected"
        )

# =========================================================
# VIEW CHAIN OF CUSTODY
# =========================================================

def view_chain():

    conn = get_connection()

    cursor = conn.cursor()

    cursor.execute("""
    SELECT filename,
           action,
           investigator,
           device,
           timestamp
    FROM chain_of_custody
    ORDER BY timestamp ASC
    """)

    rows = cursor.fetchall()

    conn.close()

    output_box.delete("1.0", tk.END)

    log_output(
        "========== CHAIN OF CUSTODY ==========\n",
        "info"
    )

    if not rows:

        log_output(
            "No custody records found",
            "warning"
        )

        return

    current_file = None

    for row in rows:

        filename, action, investigator, device, timestamp = row

        if filename != current_file:

            log_output(
                f"\nFILE: {filename}",
                "success"
            )

            current_file = filename

        log_output(
            f"[{timestamp}] "
            f"{investigator} "
            f"({device}) → {action}",
            "info"
        )


# =========================================================
# ACQUIRE EVIDENCE
# =========================================================

def acquire_evidence():

    file_path = filedialog.askopenfilename()

    if not file_path:
        return

    log_output(
        "Acquiring evidence...",
        "info"
    )

    sha256_hash, blake3_hash = generate_hash(
        file_path
    )

    store_evidence(
        file_path,
        sha256_hash,
        blake3_hash
    )

    filename = os.path.basename(file_path)

    log_action(filename, "Evidence Acquired")

    metadata = extract_metadata(file_path)

    memory = capture_memory()

    generate_report(
        filename,
        sha256_hash,
        blake3_hash,
        metadata,
        memory
    )

    log_output(
        f"[✔] Evidence Stored Successfully: {filename}",
        "success"
    )


# =========================================================
# GUI
# =========================================================

root = tk.Tk()

root.title("Digital Forensic Dashboard")

root.geometry("900x600")

root.configure(bg="#121212")


# ---------------- TITLE ----------------

tk.Label(
    root,
    text="🔍 Digital Forensic Dashboard",
    font=("Helvetica", 20, "bold"),
    fg="#00E5FF",
    bg="#121212"
).pack(pady=10)


# ---------------- BUTTON FRAME ----------------

btn_frame = tk.Frame(
    root,
    bg="#121212"
)

btn_frame.pack(pady=10)


# Acquire Button
tk.Button(
    btn_frame,
    text="Acquire Evidence",
    bg="#1E88E5",
    fg="white",
    font=("Arial", 11, "bold"),
    width=20,
    command=acquire_evidence
).grid(row=0, column=0, padx=10)


# Verify Button
tk.Button(
    btn_frame,
    text="Verify Evidence",
    bg="#43A047",
    fg="white",
    font=("Arial", 11, "bold"),
    width=20,
    command=verify_evidence
).grid(row=0, column=1, padx=10)


# Chain Button
tk.Button(
    btn_frame,
    text="View Chain",
    bg="#FB8C00",
    fg="white",
    font=("Arial", 11, "bold"),
    width=20,
    command=view_chain
).grid(row=0, column=2, padx=10)


# ---------------- REPORT ENTRY ----------------

tk.Label(
    root,
    text="Enter Report Name:",
    fg="#BBBBBB",
    bg="#121212",
    font=("Arial", 10)
).pack()


report_entry = tk.Entry(
    root,
    width=40,
    font=("Arial", 11)
)

report_entry.pack(pady=5)


# ---------------- OUTPUT BOX ----------------

output_box = tk.Text(
    root,
    height=22,
    width=105,
    bg="#000000",
    fg="white",
    font=("Consolas", 10)
)

output_box.pack(
    pady=10,
    padx=10
)


# ---------------- OUTPUT COLORS ----------------

output_box.tag_config(
    "success",
    foreground="#00FF9C"
)

output_box.tag_config(
    "error",
    foreground="#FF5252"
)

output_box.tag_config(
    "warning",
    foreground="#FFD740"
)

output_box.tag_config(
    "info",
    foreground="#40C4FF"
)


# =========================================================
# INITIALIZE DATABASE
# =========================================================

create_database()


# =========================================================
# RUN APPLICATION
# =========================================================

root.mainloop()
