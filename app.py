
import customtkinter as ctk
from tkinter import filedialog, messagebox, Menu, Toplevel, simpledialog
import random
import hashlib
import os
import sys
import threading
import time
import json
import datetime
import atexit
import base64
import secrets
import math
from typing import Optional, List, Dict, Any

# cryptography library
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

# -------------------- Constants --------------------
CACHE_DIR = os.path.join(os.path.expanduser("~"), ".ultracipher_cache")
AUTOSAVE_INTERVAL = 30
RECOVERY_FILE = os.path.join(CACHE_DIR, "recovery.json")

CHUNK_SIZE = 1024 * 1024
CHUNK_SEPARATOR = "\n---CHUNK---\n"
HEADER_V3 = "ULTRA_CIPHER_AES256GCM_v3"
PBKDF2_ITERATIONS = 600_000

# -------------------- Security (cleaned suspicious list) --------------------
SUSPICIOUS_PROCESSES = {
    # Debuggers
    "ollydbg.exe", "x64dbg.exe", "x32dbg.exe", "windbg.exe", "ida.exe", "ida64.exe",
    "devenv.exe", "immunitydebugger.exe", "processhacker.exe", "processexplorer.exe",
    "procexp.exe", "procmon.exe", "tcpview.exe", "autoruns.exe",
    # Memory Scrapers / Keyloggers
    "keylogger.exe", "spytech.exe", "refog.exe", "hookdump.exe", "apimonitor.exe",
    "apispy.exe", "winapioverride.exe", "perflogger.exe", "perfectkeylogger.exe",
    "blazingtools.exe", "goldenkeylogger.exe", "ultrasurf.exe",
}
# Removed legitimate system processes like explorer.exe, lsass.exe, spoolsv.exe

def is_debugger_attached():
    return sys.gettrace() is not None

def get_suspicious_processes():
    if not PSUTIL_AVAILABLE:
        return []
    suspicious_found = []
    try:
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            try:
                proc_name = proc.info['name']
                if proc_name and proc_name.lower() in SUSPICIOUS_PROCESSES:
                    suspicious_found.append(f"{proc_name} (PID: {proc.info['pid']})")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
    except Exception as e:
        print(f"Error scanning processes: {e}")
    return suspicious_found

def perform_security_check():
    warnings = []
    if is_debugger_attached():
        warnings.append("⚠️ A debugger is attached to this process!")
    if PSUTIL_AVAILABLE:
        suspicious = get_suspicious_processes()
        if suspicious:
            proc_list = "\n".join([f"  - {p}" for p in suspicious])
            warnings.append(f"⚠️ Potentially unsafe processes detected:\n{proc_list}\nThese may be memory scrapers or debugging tools.")
    else:
        warnings.append("⚠️ 'psutil' library not installed. Advanced process scanning is disabled.")
    if warnings:
        warning_msg = "\n\n".join(warnings)
        warning_msg += "\n\nYour master key could be compromised if you continue."
        return False, warning_msg
    return True, "✅ No immediate threats detected."

# -------------------- Legacy Core --------------------
CHAR_SET = None
BASE = 0
CHAR_TO_INDEX = {}

def init_legacy_charset():
    global CHAR_SET, BASE, CHAR_TO_INDEX
    if CHAR_SET is not None:
        return
    chars = []
    for codepoint in range(0x110000):
        if 0xD800 <= codepoint <= 0xDFFF:
            continue
        char = chr(codepoint)
        if char.isprintable():
            chars.append(char)
    CHAR_SET = chars
    BASE = len(CHAR_SET)
    CHAR_TO_INDEX = {char: idx for idx, char in enumerate(CHAR_SET)}

def derive_five_seeds_legacy(master_key: str, password: str = "") -> List[int]:
    combined = master_key + password
    if len(master_key) != 1000:
        raise ValueError("Master key must be exactly 1000 characters.")
    seeds = []
    for i in range(5):
        chunk = combined[i * 200 : (i + 1) * 200] if i < 5 else combined[-200:]
        if len(chunk) < 200:
            chunk = chunk.ljust(200, '0')
        hash_bytes = hashlib.sha256(chunk.encode('utf-8', errors='ignore')).digest()
        seed = int.from_bytes(hash_bytes[:4], 'big')
        seeds.append(seed)
    return seeds

def build_byte_permutation(seed):
    rng = random.Random(seed)
    perm = list(range(256))
    rng.shuffle(perm)
    inv_perm = [0] * 256
    for i, p in enumerate(perm):
        inv_perm[p] = i
    return perm, inv_perm

def five_layer_encrypt_bytes(data_bytes: bytes, seeds):
    for seed in seeds:
        perm, _ = build_byte_permutation(seed)
        data_bytes = bytes(perm[b] for b in data_bytes)
    return data_bytes

def five_layer_decrypt_bytes(data_bytes: bytes, seeds):
    for seed in reversed(seeds):
        _, inv_perm = build_byte_permutation(seed)
        data_bytes = bytes(inv_perm[b] for b in data_bytes)
    return data_bytes

def bytes_to_char_string(data_bytes: bytes) -> str:
    if not data_bytes:
        return ""
    num = int.from_bytes(data_bytes, 'big')
    digits = []
    while num > 0:
        num, rem = divmod(num, BASE)
        digits.append(CHAR_SET[rem])
    digits.reverse()
    return ''.join(digits)

def char_string_to_bytes(encoded_str: str) -> bytes:
    num = 0
    for char in encoded_str:
        idx = CHAR_TO_INDEX.get(char)
        if idx is None:
            raise ValueError(f"Invalid character in ciphertext: {char!r}")
        num = num * BASE + idx
    byte_len = (num.bit_length() + 7) // 8
    return num.to_bytes(byte_len, 'big')

def encrypt_bytes_legacy(data: bytes, master_key: str, password: str = "") -> bytes:
    length_prefix = len(data).to_bytes(4, 'big')
    data_with_length = length_prefix + data
    seeds = derive_five_seeds_legacy(master_key, password)
    encrypted = five_layer_encrypt_bytes(data_with_length, seeds)
    return encrypted

def decrypt_bytes_legacy(encrypted: bytes, master_key: str, password: str = "") -> bytes:
    seeds = derive_five_seeds_legacy(master_key, password)
    decrypted_with_length = five_layer_decrypt_bytes(encrypted, seeds)
    if len(decrypted_with_length) < 4:
        raise ValueError("Corrupted data.")
    original_length = int.from_bytes(decrypted_with_length[:4], 'big')
    data = decrypted_with_length[4:4+original_length]
    return data

# -------------------- AES‑256‑GCM Core --------------------
def derive_key_from_master(master_key: str, password: str, salt: bytes = None):
    if salt is None:
        salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    key = kdf.derive((master_key + password).encode('utf-8'))
    return key, salt

def encrypt_chunk_aes(data: bytes, key: bytes) -> bytes:
    iv = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()
    return iv + ciphertext + encryptor.tag

def decrypt_chunk_aes(packet: bytes, key: bytes) -> bytes:
    iv = packet[:12]
    tag = packet[-16:]
    ciphertext = packet[12:-16]
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()

# -------------------- File Encryption (Streaming) --------------------
def encrypt_file_stream_aes(in_path: str, out_path: str, master_key: str, password: str, progress_cb=None):
    file_size = os.path.getsize(in_path)
    bytes_processed = 0
    key, salt = derive_key_from_master(master_key, password)

    with open(in_path, 'rb') as fin, open(out_path, 'w', encoding='utf-8') as fout:
        fout.write(HEADER_V3 + "\n")
        fout.write(base64.b64encode(salt).decode('ascii') + "\n")
        fout.write(str(PBKDF2_ITERATIONS) + "\n")

        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            encrypted_packet = encrypt_chunk_aes(chunk, key)
            encoded_chunk = base64.b64encode(encrypted_packet).decode('ascii')
            fout.write(encoded_chunk)
            fout.write(CHUNK_SEPARATOR)

            bytes_processed += len(chunk)
            if progress_cb:
                progress_cb(bytes_processed / file_size)

def decrypt_file_stream_aes(in_path: str, out_path: str, master_key: str, password: str, progress_cb=None):
    with open(in_path, 'r', encoding='utf-8') as fin:
        header = fin.readline().strip()
        if header != HEADER_V3:
            fin.seek(0)
            first_line = fin.readline().strip()
            if first_line == "ULTRA_CIPHER_CHUNKED_v2":
                decrypt_file_stream_legacy_v2(in_path, out_path, master_key, password, progress_cb)
                return
            elif first_line == "ULTRA_CIPHER_CHUNKED_v1":
                decrypt_file_stream_legacy_v1(in_path, out_path, master_key, password, progress_cb)
                return
            else:
                decrypt_file_legacy_single(in_path, out_path, master_key, password, progress_cb)
                return

        salt_b64 = fin.readline().strip()
        salt = base64.b64decode(salt_b64)
        iterations = int(fin.readline().strip())
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
            backend=default_backend()
        )
        key = kdf.derive((master_key + password).encode('utf-8'))

        content = fin.read()
        chunks = [c for c in content.split(CHUNK_SEPARATOR) if c.strip()]
        total_chunks = len(chunks)

        with open(out_path, 'wb') as fout:
            for i, chunk_str in enumerate(chunks):
                encrypted_packet = base64.b64decode(chunk_str.strip())
                decrypted_chunk = decrypt_chunk_aes(encrypted_packet, key)
                fout.write(decrypted_chunk)
                if progress_cb:
                    progress_cb((i + 1) / total_chunks)

def decrypt_file_stream_legacy_v2(in_path, out_path, master_key, password, progress_cb):
    init_legacy_charset()
    seeds = derive_five_seeds_legacy(master_key, password)
    with open(in_path, 'r', encoding='utf-8') as fin:
        fin.readline()
        content = fin.read()
        chunks = [c for c in content.split(CHUNK_SEPARATOR) if c.strip()]
        total = len(chunks)
        with open(out_path, 'wb') as fout:
            for i, chunk_str in enumerate(chunks):
                encrypted_chunk = base64.b64decode(chunk_str.strip())
                decrypted_chunk = five_layer_decrypt_bytes(encrypted_chunk, seeds)
                fout.write(decrypted_chunk)
                if progress_cb:
                    progress_cb((i+1)/total)

def decrypt_file_stream_legacy_v1(in_path, out_path, master_key, password, progress_cb):
    init_legacy_charset()
    seeds = derive_five_seeds_legacy(master_key, password)
    with open(in_path, 'r', encoding='utf-8') as fin:
        fin.readline()
        content = fin.read()
        chunks = [c for c in content.split(CHUNK_SEPARATOR) if c.strip()]
        total = len(chunks)
        with open(out_path, 'wb') as fout:
            for i, chunk_str in enumerate(chunks):
                encrypted_chunk = char_string_to_bytes(chunk_str.strip())
                decrypted_chunk = five_layer_decrypt_bytes(encrypted_chunk, seeds)
                fout.write(decrypted_chunk)
                if progress_cb:
                    progress_cb((i+1)/total)

def decrypt_file_legacy_single(in_path, out_path, master_key, password, progress_cb):
    init_legacy_charset()
    with open(in_path, 'r', encoding='utf-8') as f:
        encoded = f.read()
    encrypted = char_string_to_bytes(encoded)
    data = decrypt_bytes_legacy(encrypted, master_key, password)
    with open(out_path, 'wb') as f:
        f.write(data)
    if progress_cb:
        progress_cb(1.0)

# -------------------- Secure Project Key --------------------
def encrypt_project_key(plain_key: str, master_password: str) -> str:
    salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    key = kdf.derive(master_password.encode('utf-8'))
    iv = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plain_key.encode('utf-8')) + encryptor.finalize()
    packet = salt + iv + ciphertext + encryptor.tag
    return base64.b64encode(packet).decode('ascii')

def decrypt_project_key(encrypted_b64: str, master_password: str) -> str:
    packet = base64.b64decode(encrypted_b64)
    salt = packet[:16]
    iv = packet[16:28]
    tag = packet[-16:]
    ciphertext = packet[28:-16]
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    key = kdf.derive(master_password.encode('utf-8'))
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    plain = decryptor.update(ciphertext) + decryptor.finalize()
    return plain.decode('utf-8')

# -------------------- Project Class --------------------
class Project:
    def __init__(self, name: str = "Untitled", path: str = None):
        self.name = name
        self.path = path
        self.encrypted_master_key: Optional[str] = None
        self.password_hint: str = ""
        self.documents: List[Dict[str, Any]] = []
        self.created = datetime.datetime.now().isoformat()
        self.modified = self.created

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "path": self.path,
            "encrypted_master_key": self.encrypted_master_key,
            "password_hint": self.password_hint,
            "documents": self.documents,
            "created": self.created,
            "modified": datetime.datetime.now().isoformat()
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'Project':
        proj = cls(data.get("name", "Untitled"), data.get("path"))
        proj.encrypted_master_key = data.get("encrypted_master_key")
        proj.password_hint = data.get("password_hint", "")
        proj.documents = data.get("documents", [])
        proj.created = data.get("created", datetime.datetime.now().isoformat())
        proj.modified = data.get("modified", proj.created)
        return proj

# -------------------- CacheManager --------------------
class CacheManager:
    def __init__(self, app_ref):
        self.app = app_ref
        self.auto_save_thread = None
        self.stop_auto_save = threading.Event()
        self.ensure_cache_dir()
        self.register_cleanup()

    def ensure_cache_dir(self):
        if not os.path.exists(CACHE_DIR):
            os.makedirs(CACHE_DIR)

    def register_cleanup(self):
        atexit.register(self.cleanup_on_exit)

    def cleanup_on_exit(self):
        if os.path.exists(RECOVERY_FILE):
            try:
                os.remove(RECOVERY_FILE)
            except:
                pass

    def start_auto_save(self):
        if self.auto_save_thread and self.auto_save_thread.is_alive():
            return
        self.stop_auto_save.clear()
        self.auto_save_thread = threading.Thread(target=self._auto_save_loop, daemon=True)
        self.auto_save_thread.start()

    def _auto_save_loop(self):
        while not self.stop_auto_save.wait(AUTOSAVE_INTERVAL):
            self.save_cache()

    def stop_auto_save_loop(self):
        self.stop_auto_save.set()
        if self.auto_save_thread:
            self.auto_save_thread.join(timeout=1)

    def save_cache(self):
        if not self.app.current_project:
            return
        docs = []
        for tab_id, tab in self.app.workspace_tabs.items():
            docs.append({
                "name": tab.title,
                "input_text": tab.input_text.get("0.0", "end").strip(),
                "output_text": tab.output_text.get("0.0", "end").strip(),
                "locked": tab.locked
            })
        cache_data = {
            "project_name": self.app.current_project.name,
            "project_path": self.app.current_project.path,
            "encrypted_master_key": self.app.current_project.encrypted_master_key,
            "password_hint": self.app.current_project.password_hint,
            "documents": docs,
            "timestamp": time.time(),
            "created": self.app.current_project.created
        }
        try:
            with open(RECOVERY_FILE, 'w', encoding='utf-8') as f:
                json.dump(cache_data, f, indent=2)
            self.app.current_project.cache_timestamp = time.time()
        except Exception as e:
            print(f"Cache save error: {e}")

    def check_for_recovery(self) -> Optional[Dict]:
        if not os.path.exists(RECOVERY_FILE):
            return None
        try:
            with open(RECOVERY_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return data
        except:
            return None

    def clear_cache(self):
        if os.path.exists(RECOVERY_FILE):
            os.remove(RECOVERY_FILE)

# -------------------- UI Components --------------------
class CardFrame(ctk.CTkFrame):
    def __init__(self, master, title="", **kwargs):
        super().__init__(master, corner_radius=12, border_width=1, border_color="#3A3F44", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        if title:
            self.header = ctk.CTkLabel(self, text=title.upper(), font=ctk.CTkFont(size=13, weight="bold"),
                                       anchor="w", padx=15, pady=10)
            self.header.grid(row=0, column=0, sticky="ew")
            self.content_frame = ctk.CTkFrame(self, fg_color="transparent")
            self.content_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0,10))
        else:
            self.content_frame = self

class IconButton(ctk.CTkButton):
    def __init__(self, master, icon="", tooltip="", **kwargs):
        width = kwargs.pop('width', 35)
        height = kwargs.pop('height', 35)
        super().__init__(master, text=icon, width=width, height=height, **kwargs)
        self.tooltip = tooltip
        self.bind("<Enter>", self.show_tooltip)
        self.bind("<Leave>", self.hide_tooltip)
        self.tooltip_label = None

    def show_tooltip(self, e):
        if self.tooltip:
            x = self.winfo_rootx() + 20
            y = self.winfo_rooty() + 40
            self.tooltip_label = ctk.CTkLabel(self.master, text=self.tooltip, fg_color="#2B2B2B",
                                              corner_radius=4, padx=5, pady=2)
            self.tooltip_label.place(x=x, y=y)

    def hide_tooltip(self, e):
        if self.tooltip_label:
            self.tooltip_label.destroy()
            self.tooltip_label = None

# -------------------- Main Application --------------------
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("green")

class UltraCipherStudio(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Ultra Cipher Pro v10.4")
        self.geometry("1440x950")
        self.minsize(1200, 750)

        self.current_project: Optional[Project] = None
        self.recent_projects: List[str] = []
        self.workspace_tabs: Dict[str, Any] = {}
        self.active_tab_id: Optional[str] = None
        self.master_key: Optional[str] = None
        self.is_processing = False
        self.key_manager_window: Optional[ctk.CTkToplevel] = None

        self.cache_manager = CacheManager(self)
        self.settings = self.load_app_settings()
        ctk.set_appearance_mode(self.settings.get("theme", "dark"))

        self._create_menu_bar()
        self._create_modern_layout()
        self.load_recent_projects_list()
        self.check_and_offer_recovery()
        self.cache_manager.start_auto_save()
        if not self.current_project:
            self.show_welcome_screen()

        self._apply_theme_to_custom_widgets()
        self.after(500, self._initial_security_check)

    def _initial_security_check(self):
        is_safe, msg = perform_security_check()
        if not is_safe:
            self.log("SECURITY WARNING: " + msg.replace('\n', ' '))
        else:
            self.log("✅ Initial security check passed.")

    # ---------- Recovery ----------
    def check_and_offer_recovery(self):
        recovery_data = self.cache_manager.check_for_recovery()
        if not recovery_data:
            return
        proj_name = recovery_data.get("project_name", "Untitled")
        timestamp = recovery_data.get("timestamp", 0)
        time_str = datetime.datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
        response = messagebox.askyesnocancel(
            "Recovery Found",
            f"Unsaved project '{proj_name}' from {time_str} was found.\n\n"
            "Do you want to recover it?\n"
            "• Yes: Restore project\n"
            "• No: Discard and start fresh\n"
            "• Cancel: Exit application"
        )
        if response is None:
            self.quit()
            sys.exit(0)
        elif response:
            self.restore_from_cache(recovery_data)
        else:
            self.cache_manager.clear_cache()

    def restore_from_cache(self, data: Dict):
        proj = Project(name=data.get("project_name", "Recovered Project"), path=data.get("project_path"))
        proj.encrypted_master_key = data.get("encrypted_master_key")
        proj.password_hint = data.get("password_hint", "")
        proj.created = data.get("created", datetime.datetime.now().isoformat())
        self.current_project = proj
        for tab_id in list(self.workspace_tabs.keys()):
            self.close_tab(tab_id)
        for doc in data.get("documents", []):
            self.add_workspace_tab(doc.get("name", "Untitled"), doc.get("input_text", ""))
            tab = self.workspace_tabs[doc["name"]]
            tab.output_text.insert("0.0", doc.get("output_text", ""))
            tab.locked = doc.get("locked", False)
        self.project_name_label.configure(text=proj.name)
        self.master_key = None
        self.update_key_display()
        self.log("Project recovered from auto-save cache.")
        self.status_label.configure(text="Project recovered from cache")

    # ---------- Menu Bar ----------
    def _create_menu_bar(self):
        self.menubar = Menu(self, relief="flat", bd=0)
        self.configure(menu=self.menubar)
        self._build_menus()

    def _build_menus(self):
        self.menubar.delete(0, "end")
        theme = ctk.get_appearance_mode()
        if theme == "Dark":
            bg = "#1e1e1e"
            fg = "#ffffff"
            active_bg = "#3a6b4c"
        else:
            bg = "#f0f0f0"
            fg = "#000000"
            active_bg = "#c0c0c0"

        self.menubar.config(bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg)

        file_menu = Menu(self.menubar, tearoff=0, bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg)
        self.menubar.add_cascade(label="File", menu=file_menu)
        file_menu.add_command(label="New Project", command=self.new_project)
        file_menu.add_command(label="Open Project...", command=self.open_project)
        file_menu.add_command(label="Save Project", command=self.save_project)
        file_menu.add_command(label="Save Project As...", command=self.save_project_as)
        file_menu.add_separator()
        file_menu.add_command(label="Import File to Workspace...", command=self.import_file)
        file_menu.add_command(label="Export Output...", command=self.export_output)
        file_menu.add_separator()
        self.recent_menu = Menu(file_menu, tearoff=0, bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg)
        file_menu.add_cascade(label="Recent Projects", menu=self.recent_menu)
        file_menu.add_separator()
        file_menu.add_command(label="Clear Cache", command=self.clear_cache)
        file_menu.add_command(label="Exit", command=self.exit_app)

        edit_menu = Menu(self.menubar, tearoff=0, bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg)
        self.menubar.add_cascade(label="Edit", menu=edit_menu)
        edit_menu.add_command(label="Undo", command=self.undo_active)
        edit_menu.add_command(label="Redo", command=self.redo_active)
        edit_menu.add_separator()
        edit_menu.add_command(label="Cut", command=self.cut_active)
        edit_menu.add_command(label="Copy", command=self.copy_active_input)
        edit_menu.add_command(label="Paste", command=self.paste_active_input)
        edit_menu.add_separator()
        edit_menu.add_command(label="Find/Replace", command=self.open_find_replace)
        edit_menu.add_separator()
        edit_menu.add_command(label="Clear Workspace", command=self.clear_active_workspace)

        document_menu = Menu(self.menubar, tearoff=0, bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg)
        self.menubar.add_cascade(label="Document", menu=document_menu)
        document_menu.add_command(label="Rename", command=self.rename_active_document)
        document_menu.add_command(label="Duplicate", command=self.duplicate_active_document)
        document_menu.add_command(label="Toggle Lock", command=self.toggle_lock_active)
        document_menu.add_separator()
        document_menu.add_command(label="Close", command=self.close_active_tab)


        tools_menu = Menu(self.menubar, tearoff=0, bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg)
        self.menubar.add_cascade(label="Tools", menu=tools_menu)
        tools_menu.add_command(label="Generate Master Key", command=self.generate_key_dialog)
        tools_menu.add_command(label="Load Master Key...", command=self.load_key_dialog)
        tools_menu.add_command(label="Key Manager", command=self.open_key_manager)
        tools_menu.add_separator()
        tools_menu.add_command(label="Encrypt File...", command=self.encrypt_file_action)
        tools_menu.add_command(label="Decrypt File...", command=self.decrypt_file_action)
        tools_menu.add_separator()
        tools_menu.add_command(label="Batch Process...", command=self.batch_process_dialog)
        tools_menu.add_separator()
        tools_menu.add_command(label="🔒 Security Check", command=self.manual_security_check)

        help_menu = Menu(self.menubar, tearoff=0, bg=bg, fg=fg, activebackground=active_bg, activeforeground=fg)
        self.menubar.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="About", command=self.show_about)

        self.update_recent_menu()

    def _apply_theme_to_custom_widgets(self):
        theme = ctk.get_appearance_mode()
        if theme == "Dark":
            header_bg = "#2b2b2b"
            sidebar_bg = "#2b2b2b"
        else:
            header_bg = "#ebebeb"
            sidebar_bg = "#ebebeb"
        self.header.configure(fg_color=header_bg)
        self.left_sidebar.configure(fg_color=sidebar_bg)
        self.right_sidebar.configure(fg_color=sidebar_bg)
        self.status_bar.configure(fg_color="#007ACC")

    # ---------- Layout ----------
    def _create_modern_layout(self):
        self.header = ctk.CTkFrame(self, height=60, corner_radius=0)
        self.header.pack(fill="x", padx=0, pady=0)
        self.header.pack_propagate(False)
        self._build_header()

        self.main_container = ctk.CTkFrame(self, fg_color="transparent")
        self.main_container.pack(fill="both", expand=True, padx=8, pady=8)

        self.left_sidebar = ctk.CTkFrame(self.main_container, width=240, corner_radius=12)
        self.left_sidebar.pack(side="left", fill="y", padx=(0,8))
        self.left_sidebar.pack_propagate(False)
        self._build_left_sidebar()

        self.center_panel = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.center_panel.pack(side="left", fill="both", expand=True)
        self._build_center_panel()

        self.right_sidebar = ctk.CTkFrame(self.main_container, width=280, corner_radius=12)
        self.right_sidebar.pack(side="right", fill="y", padx=(8,0))
        self.right_sidebar.pack_propagate(False)
        self._build_right_sidebar()

        self._build_status_bar()

    def _build_header(self):
        left = ctk.CTkFrame(self.header, fg_color="transparent")
        left.pack(side="left", padx=15, pady=10)
        ctk.CTkLabel(left, text="🔐", font=ctk.CTkFont(size=24)).pack(side="left", padx=(0,5))
        ctk.CTkLabel(left, text="Ultra Cipher Studio", font=ctk.CTkFont(size=16, weight="bold")).pack(side="left")
        ctk.CTkLabel(left, text="v10.4", font=ctk.CTkFont(size=11), text_color="#888").pack(side="left", padx=5)

        self.project_name_label = ctk.CTkLabel(self.header, text="", font=ctk.CTkFont(size=14, weight="bold"))
        self.project_name_label.pack(side="left", padx=40)

        right = ctk.CTkFrame(self.header, fg_color="transparent")
        right.pack(side="right", padx=15, pady=10)

        self.encrypt_btn = ctk.CTkButton(right, text="🔒 Encrypt", command=self.encrypt_active,
                                         fg_color="#2E8B57", hover_color="#3CB371", width=90, height=35)
        self.encrypt_btn.pack(side="left", padx=2)
        self.decrypt_btn = ctk.CTkButton(right, text="🔓 Decrypt", command=self.decrypt_active,
                                         fg_color="#8A2BE2", hover_color="#9370DB", width=90, height=35)
        self.decrypt_btn.pack(side="left", padx=2)
        self.lock_btn = ctk.CTkButton(right, text="🔓 Unlock", command=self.toggle_lock_active,
                                      fg_color="#3A3F44", hover_color="#50585E", width=90, height=35)
        self.lock_btn.pack(side="left", padx=2)

        self.encrypt_file_btn = ctk.CTkButton(right, text="📁 Encrypt File", command=self.encrypt_file_action,
                                              fg_color="#1E6F5C", hover_color="#289672", width=110, height=35)
        self.encrypt_file_btn.pack(side="left", padx=2)
        self.decrypt_file_btn = ctk.CTkButton(right, text="📂 Decrypt File", command=self.decrypt_file_action,
                                              fg_color="#8E7A3D", hover_color="#A89B5E", width=110, height=35)
        self.decrypt_file_btn.pack(side="left", padx=2)

    def _build_left_sidebar(self):
        header = ctk.CTkFrame(self.left_sidebar, fg_color="transparent", height=45)
        header.pack(fill="x", padx=10, pady=(10,5))
        ctk.CTkLabel(header, text="📁 PROJECT EXPLORER", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left")
        IconButton(header, icon="➕", tooltip="New Document", command=self.add_workspace_tab,
                   width=28, height=28).pack(side="right")

        self.doc_list_frame = ctk.CTkScrollableFrame(self.left_sidebar, fg_color="transparent")
        self.doc_list_frame.pack(fill="both", expand=True, padx=5, pady=5)

        actions_card = CardFrame(self.left_sidebar, title="QUICK ACTIONS")
        actions_card.pack(fill="x", padx=5, pady=5)
        btn_frame = actions_card.content_frame
        ctk.CTkButton(btn_frame, text="📂 Import File", command=self.import_file,
                      fg_color="#3A3F44", hover_color="#50585E", anchor="w").pack(fill="x", pady=2)
        ctk.CTkButton(btn_frame, text="⚙️ Batch Process", command=self.batch_process_dialog,
                      fg_color="#3A3F44", hover_color="#50585E", anchor="w").pack(fill="x", pady=2)
        ctk.CTkButton(btn_frame, text="🛡️ Security Check", command=self.manual_security_check,
                      fg_color="#8B0000", hover_color="#A52A2A", anchor="w").pack(fill="x", pady=2)

    def _build_center_panel(self):
        self.tab_view = ctk.CTkTabview(self.center_panel, corner_radius=10)
        self.tab_view.pack(fill="both", expand=True, padx=0, pady=0)
        self.tab_view._segmented_button.configure(font=ctk.CTkFont(size=12), height=35)

    def _build_right_sidebar(self):
        doc_info_card = CardFrame(self.right_sidebar, title="📄 DOCUMENT INFO")
        doc_info_card.pack(fill="x", padx=5, pady=5)
        self.doc_info_label = ctk.CTkLabel(doc_info_card.content_frame, text="No document selected", justify="left")
        self.doc_info_label.pack(anchor="w", padx=5, pady=5)

        key_card = CardFrame(self.right_sidebar, title="🔐 MASTER KEY")
        key_card.pack(fill="x", padx=5, pady=5)
        self.key_status_label = ctk.CTkLabel(key_card.content_frame, text="Not loaded", text_color="#FF8C00")
        self.key_status_label.pack(anchor="w", padx=5)
        self.key_preview = ctk.CTkLabel(key_card.content_frame, text="", font=ctk.CTkFont(size=10), wraplength=250)
        self.key_preview.pack(anchor="w", padx=5, pady=5)
        ctk.CTkButton(key_card.content_frame, text="Manage Key", command=self.open_key_manager,
                      fg_color="#3A3F44", hover_color="#50585E", height=30).pack(fill="x", pady=5)

        stats_card = CardFrame(self.right_sidebar, title="📊 STATISTICS")
        stats_card.pack(fill="x", padx=5, pady=5)
        self.stats_text = ctk.CTkLabel(stats_card.content_frame, text="No active document", justify="left")
        self.stats_text.pack(anchor="w", padx=5, pady=5)

        log_card = CardFrame(self.right_sidebar, title="📜 ACTIVITY LOG")
        log_card.pack(fill="both", expand=True, padx=5, pady=5)
        self.log_text = ctk.CTkTextbox(log_card.content_frame, wrap="word", font=ctk.CTkFont(size=11),
                                       fg_color="#1E1E1E", border_width=0)
        self.log_text.pack(fill="both", expand=True, padx=5, pady=5)

    def _build_status_bar(self):
        self.status_bar = ctk.CTkFrame(self, height=28, corner_radius=0, fg_color="#007ACC")
        self.status_bar.pack(fill="x", side="bottom")
        self.status_label = ctk.CTkLabel(self.status_bar, text="Ready", anchor="w", font=ctk.CTkFont(size=12))
        self.status_label.pack(side="left", padx=15, pady=2)
        self.progress_bar = ctk.CTkProgressBar(self.status_bar, width=180, height=10, progress_color="#FFFFFF")
        self.progress_bar.pack(side="right", padx=15)
        self.progress_bar.set(0)

    # ---------- Workspace Management ----------
    def add_workspace_tab(self, name=None, content=""):
        if name is None:
            name = f"Document {len(self.workspace_tabs)+1}"
        tab_id = name
        self.tab_view.add(tab_id)
        tab_frame = self.tab_view.tab(tab_id)
        tab_frame.grid_columnconfigure(0, weight=1)
        tab_frame.grid_rowconfigure(0, weight=0)
        tab_frame.grid_rowconfigure(1, weight=1)
        tab_frame.grid_rowconfigure(2, weight=0)
        tab_frame.grid_rowconfigure(3, weight=1)

        input_header = ctk.CTkFrame(tab_frame, fg_color="transparent")
        input_header.grid(row=0, column=0, padx=10, pady=(10,0), sticky="ew")
        ctk.CTkLabel(input_header, text="📥 INPUT", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left")
        btn_frame = ctk.CTkFrame(input_header, fg_color="transparent")
        btn_frame.pack(side="right")
        ctk.CTkButton(btn_frame, text="Paste", command=lambda: self.paste_active_input_tab(tab_id),
                      width=60, height=28).pack(side="left", padx=2)
        ctk.CTkButton(btn_frame, text="Copy", command=lambda: self.copy_active_input_tab(tab_id),
                      width=60, height=28).pack(side="left", padx=2)

        input_text = ctk.CTkTextbox(tab_frame, wrap="word", font=ctk.CTkFont(size=13), border_width=1,
                                    border_color="#3A3F44", undo=True)
        input_text.grid(row=1, column=0, padx=10, pady=5, sticky="nsew")
        input_text.insert("0.0", content)

        output_header = ctk.CTkFrame(tab_frame, fg_color="transparent")
        output_header.grid(row=2, column=0, padx=10, pady=(5,0), sticky="ew")
        ctk.CTkLabel(output_header, text="📤 OUTPUT", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left")
        btn_frame2 = ctk.CTkFrame(output_header, fg_color="transparent")
        btn_frame2.pack(side="right")
        ctk.CTkButton(btn_frame2, text="Copy", command=lambda: self.copy_output_tab(tab_id),
                      width=60, height=28).pack(side="left", padx=2)
        ctk.CTkButton(btn_frame2, text="Save", command=lambda: self.save_output_tab(tab_id),
                      width=60, height=28).pack(side="left", padx=2)

        output_text = ctk.CTkTextbox(tab_frame, wrap="word", font=ctk.CTkFont(size=13), border_width=1,
                                     border_color="#3A3F44")
        output_text.grid(row=3, column=0, padx=10, pady=5, sticky="nsew")

        class TabObj: pass
        tab = TabObj()
        tab.title = name
        tab.input_text = input_text
        tab.output_text = output_text
        tab.locked = False
        self.workspace_tabs[tab_id] = tab

        self.tab_view.set(tab_id)
        self.active_tab_id = tab_id
        self.update_document_list()
        self.log(f"Created new document: {name}")
        self.update_doc_info()

    def update_document_list(self):
        for widget in self.doc_list_frame.winfo_children():
            widget.destroy()
        for tab_id, tab in self.workspace_tabs.items():
            frame = ctk.CTkFrame(self.doc_list_frame, fg_color="transparent")
            frame.pack(fill="x", pady=1)
            lock_icon = "🔒 " if tab.locked else "📄 "
            btn = ctk.CTkButton(frame, text=f"{lock_icon}{tab.title}", anchor="w", fg_color="transparent",
                                hover_color="#3A6B4C", command=lambda tid=tab_id: self.switch_tab(tid))
            btn.pack(side="left", fill="x", expand=True)
            btn.bind("<Double-Button-1>", lambda e, tid=tab_id: self.rename_document_dialog(tid))
            btn.bind("<Button-3>", lambda e, tid=tab_id: self.show_document_context_menu(e, tid))
            ctk.CTkButton(frame, text="✕", width=22, fg_color="transparent", hover_color="#8B0000",
                          command=lambda tid=tab_id: self.close_tab(tid)).pack(side="right")

    def show_document_context_menu(self, event, tab_id):
        menu = Menu(self, tearoff=0, bg="#2b2b2b", fg="#ffffff", activebackground="#3a6b4c")
        menu.add_command(label="Rename", command=lambda: self.rename_document_dialog(tab_id))
        menu.add_command(label="Duplicate", command=lambda: self.duplicate_document(tab_id))
        menu.add_separator()
        lock_text = "Unlock" if self.workspace_tabs[tab_id].locked else "Lock"
        menu.add_command(label=lock_text, command=lambda: self.toggle_lock_document(tab_id))
        menu.add_separator()
        menu.add_command(label="Close", command=lambda: self.close_tab(tab_id))
        menu.tk_popup(event.x_root, event.y_root)

    def rename_document_dialog(self, tab_id):
        new_name = simpledialog.askstring("Rename Document", "Enter new name:", initialvalue=tab_id)
        if new_name and new_name != tab_id and new_name not in self.workspace_tabs:
            tab = self.workspace_tabs[tab_id]
            tab.title = new_name
            input_content = tab.input_text.get("0.0", "end").strip()
            output_content = tab.output_text.get("0.0", "end").strip()
            locked = tab.locked
            self.close_tab(tab_id)
            self.add_workspace_tab(new_name, input_content)
            new_tab = self.workspace_tabs[new_name]
            new_tab.output_text.insert("0.0", output_content)
            new_tab.locked = locked
            self.log(f"Renamed document '{tab_id}' to '{new_name}'")
            self.cache_manager.save_cache()
        elif new_name in self.workspace_tabs:
            messagebox.showerror("Error", "A document with that name already exists.")

    def duplicate_document(self, tab_id):
        tab = self.workspace_tabs[tab_id]
        new_name = f"{tab.title} (Copy)"
        counter = 1
        while new_name in self.workspace_tabs:
            new_name = f"{tab.title} (Copy {counter})"
            counter += 1
        input_content = tab.input_text.get("0.0", "end").strip()
        output_content = tab.output_text.get("0.0", "end").strip()
        self.add_workspace_tab(new_name, input_content)
        new_tab = self.workspace_tabs[new_name]
        new_tab.output_text.insert("0.0", output_content)
        new_tab.locked = tab.locked
        self.log(f"Duplicated document '{tab_id}' as '{new_name}'")
        self.cache_manager.save_cache()

    def toggle_lock_document(self, tab_id):
        tab = self.workspace_tabs[tab_id]
        tab.locked = not tab.locked
        state = "locked" if tab.locked else "unlocked"
        tab.input_text.configure(state="disabled" if tab.locked else "normal")
        self.log(f"Document '{tab_id}' {state}")
        self.update_document_list()
        if self.active_tab_id == tab_id:
            self.update_lock_button()
        self.cache_manager.save_cache()

    def toggle_lock_active(self):
        if self.active_tab_id:
            self.toggle_lock_document(self.active_tab_id)

    def update_lock_button(self):
        tab = self.get_active_tab()
        if tab:
            self.lock_btn.configure(text="🔒 Lock" if tab.locked else "🔓 Unlock")

    def switch_tab(self, tab_id):
        self.tab_view.set(tab_id)
        self.active_tab_id = tab_id
        self.update_stats()
        self.update_doc_info()
        self.update_lock_button()

    def close_tab(self, tab_id):
        if tab_id in self.workspace_tabs:
            self.tab_view.delete(tab_id)
            del self.workspace_tabs[tab_id]
            if self.workspace_tabs:
                first = next(iter(self.workspace_tabs))
                self.tab_view.set(first)
                self.active_tab_id = first
            else:
                self.active_tab_id = None
            self.update_document_list()
            self.update_doc_info()
            self.log(f"Closed document: {tab_id}")

    def close_active_tab(self):
        if self.active_tab_id:
            self.close_tab(self.active_tab_id)

    def rename_active_document(self):
        if self.active_tab_id:
            self.rename_document_dialog(self.active_tab_id)

    def duplicate_active_document(self):
        if self.active_tab_id:
            self.duplicate_document(self.active_tab_id)

    def get_active_tab(self):
        if self.active_tab_id and self.active_tab_id in self.workspace_tabs:
            return self.workspace_tabs[self.active_tab_id]
        return None

    def update_doc_info(self):
        tab = self.get_active_tab()
        if tab:
            inp = tab.input_text.get("0.0", "end").strip()
            out = tab.output_text.get("0.0", "end").strip()
            info = f"Name: {tab.title}\n"
            info += f"Locked: {'Yes' if tab.locked else 'No'}\n"
            info += f"Input chars: {len(inp)}\n"
            info += f"Output chars: {len(out)}"
            self.doc_info_label.configure(text=info)
        else:
            self.doc_info_label.configure(text="No document selected")

    # ---------- Security Actions ----------
    def manual_security_check(self):
        self.status_label.configure(text="🔍 Running security check...")
        self.update_idletasks()
        is_safe, msg = perform_security_check()
        if is_safe:
            messagebox.showinfo("Security Check", f"✅ {msg}\n\nNo immediate threats detected.")
            self.log("✅ Manual security check: " + msg)
        else:
            messagebox.showerror("⚠️ Security Warning!", msg)
            self.log("⚠️ Manual security check: " + msg.replace('\n', ' '))
        self.status_label.configure(text="Ready")

    def _secure_key_generation(self):
        is_safe, msg = perform_security_check()
        if not is_safe:
            response = messagebox.askyesno(
                "⚠️ Security Risk Detected!",
                f"{msg}\n\nDo you still want to proceed? (NOT RECOMMENDED)"
            )
            if not response:
                return False
        return True

    # ---------- Project Management ----------
    def new_project(self):
        if self.current_project:
            if not messagebox.askyesno("New Project", "Save changes to current project?"):
                pass
            else:
                self.save_project()
        self.current_project = Project(name="New Project")
        for tab_id in list(self.workspace_tabs.keys()):
            self.close_tab(tab_id)
        self.add_workspace_tab("Welcome", "Welcome to Ultra Cipher Studio!\n\nStart by creating a new project or generating a master key.")
        self.project_name_label.configure(text="New Project")
        self.master_key = None
        self.update_key_display()
        self.log("Created new project")
        self.cache_manager.save_cache()

    def open_project(self):
        file_path = filedialog.askopenfilename(filetypes=[("Ultra Cipher Project", "*.ucp"), ("All Files", "*.*")])
        if not file_path: return
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            proj = Project.from_dict(data)
            proj.path = file_path
            if proj.encrypted_master_key:
                mp = simpledialog.askstring("Master Password", "Enter project master password:", show='*')
                if not mp:
                    messagebox.showerror("Error", "Password is required to open this project.")
                    return
                try:
                    plain_key = decrypt_project_key(proj.encrypted_master_key, mp)
                    if len(plain_key) != 1000:
                        raise ValueError("Decrypted key has wrong length.")
                    self.master_key = plain_key
                except Exception as e:
                    messagebox.showerror("Error", f"Failed to unlock project key: {e}")
                    return
            else:
                self.master_key = data.get("master_key")
            self.current_project = proj
            for tab_id in list(self.workspace_tabs.keys()):
                self.close_tab(tab_id)
            for doc in proj.documents:
                self.add_workspace_tab(doc.get("name", "Untitled"), doc.get("input_text", ""))
                tab = self.workspace_tabs[doc["name"]]
                tab.output_text.insert("0.0", doc.get("output_text", ""))
                tab.locked = doc.get("locked", False)
            self.project_name_label.configure(text=proj.name)
            self.update_key_display()
            self.add_to_recent(file_path)
            self.log(f"Opened project: {proj.name}")
            self.cache_manager.save_cache()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to open project: {e}")

    def save_project(self):
        if not self.current_project: return self.save_project_as()
        if not self.current_project.path: return self.save_project_as()
        self._save_project_to_path(self.current_project.path)

    def save_project_as(self):
        file_path = filedialog.asksaveasfilename(defaultextension=".ucp", filetypes=[("Ultra Cipher Project", "*.ucp")])
        if not file_path: return
        self._save_project_to_path(file_path)

    def _save_project_to_path(self, path):
        if not self.current_project: return
        docs = []
        for tab_id, tab in self.workspace_tabs.items():
            docs.append({
                "name": tab.title,
                "input_text": tab.input_text.get("0.0", "end").strip(),
                "output_text": tab.output_text.get("0.0", "end").strip(),
                "locked": tab.locked
            })
        self.current_project.documents = docs
        if self.master_key:
            mp = simpledialog.askstring("Set Master Password",
                                        "Enter a password to protect the master key in this project (leave empty to store in plain):",
                                        show='*')
            if mp:
                self.current_project.encrypted_master_key = encrypt_project_key(self.master_key, mp)
                self.current_project.password_hint = ""
            else:
                self.current_project.encrypted_master_key = None
        else:
            self.current_project.encrypted_master_key = None

        self.current_project.path = path
        self.current_project.name = os.path.splitext(os.path.basename(path))[0]
        data = self.current_project.to_dict()
        if "master_key" in data:
            del data["master_key"]
        try:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            self.project_name_label.configure(text=self.current_project.name)
            self.add_to_recent(path)
            self.log(f"Project saved: {path}")
            self.status_label.configure(text="Project saved")
            self.cache_manager.clear_cache()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save: {e}")

    # ---------- Recent Projects ----------
    def load_recent_projects_list(self):
        try:
            with open(os.path.join(CACHE_DIR, "recent_projects.json"), 'r') as f:
                self.recent_projects = json.load(f)
        except:
            self.recent_projects = []
        self.update_recent_menu()

    def add_to_recent(self, path):
        if path in self.recent_projects:
            self.recent_projects.remove(path)
        self.recent_projects.insert(0, path)
        self.recent_projects = self.recent_projects[:10]
        with open(os.path.join(CACHE_DIR, "recent_projects.json"), 'w') as f:
            json.dump(self.recent_projects, f)
        self.update_recent_menu()

    def update_recent_menu(self):
        self.recent_menu.delete(0, "end")
        for p in self.recent_projects:
            self.recent_menu.add_command(label=os.path.basename(p), command=lambda path=p: self.open_project_by_path(path))
        if not self.recent_projects:
            self.recent_menu.add_command(label="(No recent projects)", state="disabled")

    def open_project_by_path(self, path):
        if os.path.exists(path):
            self.open_project()
        else:
            messagebox.showerror("Error", "File not found.")
            self.recent_projects.remove(path)

    # ---------- Modal Helper ----------
    def _make_modal(self, dialog):
        dialog.transient(self)
        dialog.grab_set()
        dialog.focus_force()
        dialog.lift()
        dialog.after(10, lambda: dialog.focus_force())

    # ---------- Key Management ----------
    def _update_key_manager_display(self):
        if self.key_manager_window and self.key_manager_window.winfo_exists():
            for child in self.key_manager_window.winfo_children():
                if isinstance(child, ctk.CTkLabel) and "Current Key:" in child.cget("text"):
                    if self.master_key:
                        preview = self.master_key[:80] + " ... " + self.master_key[-40:]
                        child.configure(text=f"Current Key: {preview}")
                    else:
                        child.configure(text="No key loaded")
                elif isinstance(child, ctk.CTkProgressBar):
                    if self.master_key:
                        entropy = self.calculate_entropy(self.master_key)
                        child.set(min(entropy / 8000, 1.0))
                    else:
                        child.set(0)
            self.update_key_display()

    def generate_key_dialog(self):
        if not self._secure_key_generation():
            return
        dialog = ctk.CTkToplevel(self)
        dialog.title("Generate Master Key")
        dialog.geometry("400x300")
        self._make_modal(dialog)
        ctk.CTkLabel(dialog, text="Generate New Master Key", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)
        ctk.CTkLabel(dialog, text="Charset:").pack()
        charset_var = ctk.StringVar(value="all")
        ctk.CTkRadioButton(dialog, text="All Unicode", variable=charset_var, value="all").pack()
        ctk.CTkRadioButton(dialog, text="Latin Extended", variable=charset_var, value="latin").pack()
        ctk.CTkRadioButton(dialog, text="ASCII only", variable=charset_var, value="ascii").pack()

        def generate_and_close():
            try:
                key = generate_master_key(charset_var.get())
                self.master_key = key
                self.update_key_display()
                self._update_key_manager_display()
                self.log("Generated new master key")
                self.cache_manager.save_cache()
            except Exception as e:
                messagebox.showerror("Error", f"Failed to generate key: {e}")
            finally:
                dialog.destroy()
                if self.key_manager_window and self.key_manager_window.winfo_exists():
                    self.key_manager_window.destroy()
                    self.key_manager_window = None

        ctk.CTkButton(dialog, text="Generate", command=generate_and_close).pack(pady=10)


    def load_key_dialog(self):
        file_path = filedialog.askopenfilename(filetypes=[("Key files", "*.key"), ("All", "*")])
        if file_path:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    key = f.read()
                if len(key) != 1000:
                    messagebox.showerror("Invalid", "Key must be exactly 1000 characters.")
                    return
                self.master_key = key
                self.update_key_display()
                self._update_key_manager_display()
                self.log(f"Loaded key from {os.path.basename(file_path)}")
                self.cache_manager.save_cache()
                if self.key_manager_window and self.key_manager_window.winfo_exists():
                    self.key_manager_window.destroy()
                    self.key_manager_window = None
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def open_key_manager(self):
        if self.key_manager_window and self.key_manager_window.winfo_exists():
            self.key_manager_window.lift()
            self.key_manager_window.focus_force()
            return
        manager = ctk.CTkToplevel(self)
        manager.title("Key Manager")
        manager.geometry("600x400")
        self._make_modal(manager)
        self.key_manager_window = manager
        manager.protocol("WM_DELETE_WINDOW", self._on_key_manager_close)

        ctk.CTkLabel(manager, text="Master Key Manager", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)
        if self.master_key:
            preview = self.master_key[:80] + " ... " + self.master_key[-40:]
            ctk.CTkLabel(manager, text=f"Current Key: {preview}", wraplength=550).pack(pady=5)
        else:
            ctk.CTkLabel(manager, text="No key loaded").pack(pady=5)
        btn_frame = ctk.CTkFrame(manager, fg_color="transparent")
        btn_frame.pack(pady=10)
        ctk.CTkButton(btn_frame, text="Generate New", command=self.generate_key_dialog).pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text="Load from File", command=self.load_key_dialog).pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text="Save to File", command=self.save_key_dialog).pack(side="left", padx=5)
        ctk.CTkLabel(manager, text="Key Strength:").pack(pady=(20,0))
        strength = ctk.CTkProgressBar(manager, width=400)
        strength.pack()
        if self.master_key:
            entropy = self.calculate_entropy(self.master_key)
            strength.set(min(entropy / 8000, 1.0))
        else:
            strength.set(0)

    def _on_key_manager_close(self):
        self.key_manager_window.destroy()
        self.key_manager_window = None

    def save_key_dialog(self):
        if not self.master_key:
            messagebox.showwarning("No Key", "No key to save.")
            return
        file_path = filedialog.asksaveasfilename(defaultextension=".key")
        if file_path:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(self.master_key)
            self.log(f"Key saved to {os.path.basename(file_path)}")

    def update_key_display(self):
        if self.master_key:
            self.key_status_label.configure(text="✅ Loaded", text_color="#00FF7F")
            preview = self.master_key[:40] + "..." + self.master_key[-20:]
            self.key_preview.configure(text=preview)
        else:
            self.key_status_label.configure(text="⚠️ Not loaded", text_color="#FF8C00")
            self.key_preview.configure(text="")

    def calculate_entropy(self, data: str) -> float:
        """Calculate Shannon entropy in bits."""
        if not data:
            return 0.0
        freq = {}
        for c in data:
            freq[c] = freq.get(c, 0) + 1
        entropy = 0.0
        length = len(data)
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy * length

    # ---------- Editing Actions ----------
    def undo_active(self):
        tab = self.get_active_tab()
        if tab and not tab.locked:
            try:
                tab.input_text.edit_undo()
            except:
                pass

    def redo_active(self):
        tab = self.get_active_tab()
        if tab and not tab.locked:
            try:
                tab.input_text.edit_redo()
            except:
                pass

    def cut_active(self):
        tab = self.get_active_tab()
        if tab and not tab.locked:
            try:
                tab.input_text.event_generate("<<Cut>>")
            except:
                pass

    def open_find_replace(self):
        tab = self.get_active_tab()
        if not tab:
            return
        dialog = ctk.CTkToplevel(self)
        dialog.title("Find and Replace")
        dialog.geometry("400x200")
        self._make_modal(dialog)
        ctk.CTkLabel(dialog, text="Find:").grid(row=0, column=0, padx=10, pady=10)
        find_entry = ctk.CTkEntry(dialog, width=200)
        find_entry.grid(row=0, column=1, padx=10, pady=10)
        ctk.CTkLabel(dialog, text="Replace with:").grid(row=1, column=0, padx=10, pady=10)
        replace_entry = ctk.CTkEntry(dialog, width=200)
        replace_entry.grid(row=1, column=1, padx=10, pady=10)

        def find():
            tab.input_text.tag_remove("find", "1.0", "end")
            search = find_entry.get()
            if search:
                start = "1.0"
                while True:
                    pos = tab.input_text.search(search, start, stopindex="end")
                    if not pos:
                        break
                    end = f"{pos}+{len(search)}c"
                    tab.input_text.tag_add("find", pos, end)
                    start = end
                tab.input_text.tag_config("find", background="yellow", foreground="black")

        def replace():
            search = find_entry.get()
            replace = replace_entry.get()
            content = tab.input_text.get("1.0", "end")
            new_content = content.replace(search, replace)
            tab.input_text.delete("1.0", "end")
            tab.input_text.insert("1.0", new_content)

        ctk.CTkButton(dialog, text="Find All", command=find).grid(row=2, column=0, pady=10)
        ctk.CTkButton(dialog, text="Replace All", command=replace).grid(row=2, column=1, pady=10)

    # ---------- Encryption Actions ----------
    def encrypt_active(self):
        if self.is_processing:
            messagebox.showinfo("Busy", "Another operation is in progress.")
            return
        tab = self.get_active_tab()
        if not tab: return
        if not self.master_key:
            messagebox.showwarning("No Key", "Load or generate a master key first.")
            return
        plain = tab.input_text.get("0.0", "end").strip()
        if not plain:
            messagebox.showinfo("Empty", "Input is empty.")
            return
        self.run_operation("Encrypting document...", self._encrypt_thread, plain, "", tab)

    def _encrypt_thread(self, plain, password, tab, progress_cb):
        try:
            init_legacy_charset()
            cipher = encrypt_full(plain, self.master_key, password)
            progress_cb(1.0)
            self.after(0, lambda: tab.output_text.delete("0.0", "end"))
            self.after(0, lambda: tab.output_text.insert("0.0", cipher))
            self.after(0, lambda: self.status_label.configure(text="Encryption complete"))
            self.log(f"Encrypted document: {tab.title}")
            self.cache_manager.save_cache()
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Encryption Error", str(e)))

    def decrypt_active(self):
        if self.is_processing:
            messagebox.showinfo("Busy", "Another operation is in progress.")
            return
        tab = self.get_active_tab()
        if not tab: return
        if not self.master_key:
            messagebox.showwarning("No Key", "Load or generate a master key first.")
            return
        cipher = tab.input_text.get("0.0", "end").strip()
        if not cipher:
            messagebox.showinfo("Empty", "Input is empty.")
            return
        self.run_operation("Decrypting document...", self._decrypt_thread, cipher, "", tab)

    def _decrypt_thread(self, cipher, password, tab, progress_cb):
        try:
            init_legacy_charset()
            plain = decrypt_full(cipher, self.master_key, password)
            progress_cb(1.0)
            self.after(0, lambda: tab.output_text.delete("0.0", "end"))
            self.after(0, lambda: tab.output_text.insert("0.0", plain))
            self.after(0, lambda: self.status_label.configure(text="Decryption complete"))
            self.log(f"Decrypted document: {tab.title}")
            self.cache_manager.save_cache()
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Decryption Error", str(e)))

    def encrypt_file_action(self):
        if self.is_processing:
            messagebox.showinfo("Busy", "Another operation is in progress.")
            return
        if not self.master_key:
            messagebox.showwarning("No Key", "Load or generate a master key first.")
            return
        in_path = filedialog.askopenfilename(title="Select File to Encrypt")
        if not in_path:
            return
        base_name = os.path.basename(in_path)
        out_path = filedialog.asksaveasfilename(
            title="Save Encrypted File As",
            defaultextension=".enc",
            initialfile=base_name + ".enc",
            filetypes=[("Encrypted Files", "*.enc"), ("All Files", "*.*")]
        )
        if not out_path:
            return
        self.run_operation("Encrypting file...", self._encrypt_file_thread, in_path, out_path, "")

    def _encrypt_file_thread(self, in_path, out_path, password, progress_cb):
        try:
            encrypt_file_stream_aes(in_path, out_path, self.master_key, password, progress_cb)
            self.after(0, lambda: self.status_label.configure(text=f"File encrypted: {os.path.basename(out_path)}"))
            self.log(f"Encrypted file: {os.path.basename(in_path)} -> {os.path.basename(out_path)}")
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Encryption Error", str(e)))

    def decrypt_file_action(self):
        if self.is_processing:
            messagebox.showinfo("Busy", "Another operation is in progress.")
            return
        if not self.master_key:
            messagebox.showwarning("No Key", "Load or generate a master key first.")
            return
        in_path = filedialog.askopenfilename(
            title="Select Encrypted File",
            filetypes=[("Encrypted Files", "*.enc"), ("All Files", "*.*")]
        )
        if not in_path:
            return
        base = os.path.basename(in_path)
        if base.lower().endswith('.enc'):
            out_suggest = base[:-4]
        else:
            out_suggest = base + "_decrypted"
        out_path = filedialog.asksaveasfilename(
            title="Save Decrypted File As",
            initialfile=out_suggest,
            defaultextension="",
            filetypes=[
                ("All Files", "*.*"),
                ("Images", "*.png;*.jpg;*.jpeg;*.gif;*.bmp"),
                ("Documents", "*.pdf;*.docx;*.xlsx;*.pptx"),
                ("Text Files", "*.txt"),
                ("Archives", "*.zip;*.rar;*.7z")
            ]
        )
        if not out_path:
            return
        if '.' not in os.path.basename(out_path):
            if not messagebox.askyesno("No Extension", "The file has no extension. Are you sure?"):
                return
        self.run_operation("Decrypting file...", self._decrypt_file_thread, in_path, out_path, "")

    def _decrypt_file_thread(self, in_path, out_path, password, progress_cb):
        try:
            decrypt_file_stream_aes(in_path, out_path, self.master_key, password, progress_cb)
            self.after(0, lambda: self.status_label.configure(text=f"File decrypted: {os.path.basename(out_path)}"))
            self.log(f"Decrypted file: {os.path.basename(in_path)} -> {os.path.basename(out_path)}")
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Decryption Error", str(e)))

    # ---------- Operation Wrapper ----------
    def run_operation(self, message, target_func, *args):
        self.is_processing = True
        self.status_label.configure(text=message)
        self.progress_bar.set(0)
        self.encrypt_btn.configure(state="disabled")
        self.decrypt_btn.configure(state="disabled")
        self.encrypt_file_btn.configure(state="disabled")
        self.decrypt_file_btn.configure(state="disabled")

        def progress_cb(value):
            self.after(0, lambda: self.progress_bar.set(value))

        def wrapper():
            try:
                target_func(*args, progress_cb)
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Error", str(e)))
            finally:
                self.after(0, self.operation_finished)

        threading.Thread(target=wrapper, daemon=True).start()

    def operation_finished(self):
        self.is_processing = False
        self.progress_bar.set(0)
        self.status_label.configure(text="Ready")
        self.encrypt_btn.configure(state="normal")
        self.decrypt_btn.configure(state="normal")
        self.encrypt_file_btn.configure(state="normal")
        self.decrypt_file_btn.configure(state="normal")

    # ---------- Cache & Misc ----------
    def clear_cache(self):
        self.cache_manager.clear_cache()
        self.log("Cache cleared")
        self.status_label.configure(text="Cache cleared")

    def exit_app(self):
        self.cache_manager.stop_auto_save_loop()
        if self.current_project:
            self.cache_manager.save_cache()
        self.quit()

    def log(self, message):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_text.insert("end", f"[{timestamp}] {message}\n")
        self.log_text.see("end")

    def update_stats(self):
        tab = self.get_active_tab()
        if tab:
            inp = tab.input_text.get("0.0", "end").strip()
            out = tab.output_text.get("0.0", "end").strip()
            stats = f"Input: {len(inp)} chars\nOutput: {len(out)} chars"
            if out and inp:
                ratio = len(out)/len(inp)
                stats += f"\nExpansion: {ratio:.2f}x"
            self.stats_text.configure(text=stats)
        else:
            self.stats_text.configure(text="No active document")
        self.update_doc_info()

    def copy_active_input(self):
        tab = self.get_active_tab()
        if tab:
            text = tab.input_text.get("0.0", "end").strip()
            self.clipboard_clear()
            self.clipboard_append(text)
            self.log("Input copied to clipboard")

    def paste_active_input(self):
        tab = self.get_active_tab()
        if tab and not tab.locked:
            try:
                text = self.clipboard_get()
                tab.input_text.delete("0.0", "end")
                tab.input_text.insert("0.0", text)
                self.log("Pasted into input")
                self.cache_manager.save_cache()
            except:
                pass

    def copy_active_input_tab(self, tab_id):
        if tab_id in self.workspace_tabs:
            tab = self.workspace_tabs[tab_id]
            text = tab.input_text.get("0.0", "end").strip()
            self.clipboard_clear()
            self.clipboard_append(text)
            self.log(f"Copied input from {tab.title}")

    def paste_active_input_tab(self, tab_id):
        if tab_id in self.workspace_tabs:
            tab = self.workspace_tabs[tab_id]
            if tab.locked:
                messagebox.showinfo("Locked", "Document is locked.")
                return
            try:
                text = self.clipboard_get()
                tab.input_text.delete("0.0", "end")
                tab.input_text.insert("0.0", text)
                self.log(f"Pasted into {tab.title}")
                self.cache_manager.save_cache()
            except:
                pass

    def copy_output_tab(self, tab_id):
        if tab_id in self.workspace_tabs:
            tab = self.workspace_tabs[tab_id]
            text = tab.output_text.get("0.0", "end").strip()
            self.clipboard_clear()
            self.clipboard_append(text)
            self.log(f"Copied output from {tab.title}")

    def save_output_tab(self, tab_id):
        if tab_id in self.workspace_tabs:
            tab = self.workspace_tabs[tab_id]
            content = tab.output_text.get("0.0", "end").strip()
            if not content:
                messagebox.showinfo("Empty", "Output is empty.")
                return
            file_path = filedialog.asksaveasfilename(defaultextension=".txt")
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(content)
                self.log(f"Exported output to {os.path.basename(file_path)}")

    def clear_active_workspace(self):
        tab = self.get_active_tab()
        if tab and not tab.locked:
            tab.input_text.delete("0.0", "end")
            tab.output_text.delete("0.0", "end")
            self.log(f"Cleared workspace: {tab.title}")
            self.cache_manager.save_cache()

    def import_file(self):
        file_path = filedialog.askopenfilename()
        if file_path:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read()
                name = os.path.basename(file_path)
                self.add_workspace_tab(name, content)
                self.log(f"Imported file: {name}")
                self.cache_manager.save_cache()
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def export_output(self):
        tab = self.get_active_tab()
        if not tab: return
        content = tab.output_text.get("0.0", "end").strip()
        if not content:
            messagebox.showinfo("Empty", "Output is empty.")
            return
        file_path = filedialog.asksaveasfilename(defaultextension=".txt")
        if file_path:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(content)
            self.log(f"Exported output to {os.path.basename(file_path)}")

    def batch_process_dialog(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title("Batch Process")
        dialog.geometry("500x300")
        self._make_modal(dialog)
        ctk.CTkLabel(dialog, text="Batch Processing", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)
        ctk.CTkLabel(dialog, text="Select files and output directory.").pack(pady=20)
        ctk.CTkButton(dialog, text="Close", command=dialog.destroy).pack(pady=10)

    def set_theme(self, theme):
        ctk.set_appearance_mode(theme)
        self.settings["theme"] = theme
        self.save_app_settings()
        self._build_menus()
        self._apply_theme_to_custom_widgets()
        self.log(f"Theme changed to {theme}")

    def show_about(self):
        messagebox.showinfo("About", """
        
               Ultra Cipher Pro
نسخه 10.5

یک ابزار حرفه‌ای رمزنگاری با الگوریتم AES-256-GCM
طراحی شده برای امنیت و سادگی

———————————————————————
سازنده: محمد طاها بخشی
ایمیل: iamnotmamad@chmail.ir
پشتیبانی: 09108094355

"ما پشتیبان انتقادات شما هستیم!"
———————————————————————

با تشکر از اعتماد شما
        
        
        """)

    def show_welcome_screen(self):
        if not self.current_project and not self.workspace_tabs:
            self.add_workspace_tab("Welcome", "Welcome to Ultra Cipher Studio!\n\nStart by creating a new project or generating a master key.")

    def load_app_settings(self):
        try:
            with open(os.path.join(CACHE_DIR, "studio_settings.json"), 'r') as f:
                return json.load(f)
        except:
            return {"theme": "dark"}

    def save_app_settings(self):
        try:
            os.makedirs(CACHE_DIR, exist_ok=True)
            with open(os.path.join(CACHE_DIR, "studio_settings.json"), 'w') as f:
                json.dump(self.settings, f)
        except:
            pass

# -------------------- Legacy Master Key Generation --------------------
def generate_master_key(charset: str = "all") -> str:
    init_legacy_charset()
    if charset == "all":
        pool = CHAR_SET
    elif charset == "latin":
        pool = [chr(i) for i in range(32, 127)] + [chr(i) for i in range(0xA0, 0x24F) if chr(i).isprintable()]
    elif charset == "ascii":
        pool = [chr(i) for i in range(32, 127)]
    else:
        pool = CHAR_SET
    return ''.join(random.choices(pool, k=1000))

def encrypt_full(plain_text: str, master_key: str, password: str = "") -> str:
    data = plain_text.encode('utf-8')
    encrypted = encrypt_bytes_legacy(data, master_key, password)
    return bytes_to_char_string(encrypted)

def decrypt_full(cipher_text: str, master_key: str, password: str = "") -> str:
    encrypted_bytes = char_string_to_bytes(cipher_text)
    data = decrypt_bytes_legacy(encrypted_bytes, master_key, password)
    return data.decode('utf-8')

if __name__ == "__main__":
    app = UltraCipherStudio()
    app.mainloop()