import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading

from crypto import key_derivation, aes_cipher, file_format
from utils import logger
from cryptography.exceptions import InvalidTag

log = logger.setup_logger()

class CryptoVaultApp(tk.Tk):
    def __init__(self):
        super().__init__()
        
        self.title("CryptoVault")
        self.geometry("600x450")
        self.resizable(False, False)
        
        # Style
        self.style = ttk.Style(self)
        self.style.theme_use('clam')  # A reasonably clean cross-platform theme
        
        # Variables
        self.file_path = tk.StringVar()
        self.show_password = tk.BooleanVar(value=False)
        self.status_message = tk.StringVar(value="Ready")
        
        self._create_widgets()
        
    def _create_widgets(self):
        # Main Container
        main_frame = ttk.Frame(self, padding="20 20 20 20")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title
        title_label = ttk.Label(
            main_frame, 
            text="CryptoVault", 
            font=("Helvetica", 24, "bold")
        )
        title_label.pack(pady=(0, 20))
        
        # File Selection Section
        file_frame = ttk.LabelFrame(main_frame, text="Target File", padding="10 10 10 10")
        file_frame.pack(fill=tk.X, pady=(0, 15))
        
        self.file_entry = ttk.Entry(file_frame, textvariable=self.file_path, state='readonly')
        self.file_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        browse_btn = ttk.Button(file_frame, text="Browse...", command=self.browse_file)
        browse_btn.pack(side=tk.RIGHT)
        
        # Master Key Section
        key_frame = ttk.LabelFrame(main_frame, text="Master Key", padding="10 10 10 10")
        key_frame.pack(fill=tk.X, pady=(0, 20))
        
        self.password_entry = ttk.Entry(key_frame, show="*")
        self.password_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        # Show/Hide Toggle
        self.toggle_btn = ttk.Checkbutton(
            key_frame, 
            text="Show", 
            variable=self.show_password, 
            command=self.toggle_password_visibility
        )
        self.toggle_btn.pack(side=tk.RIGHT)
        
        # Actions Section
        action_frame = ttk.Frame(main_frame)
        action_frame.pack(fill=tk.X, pady=(0, 20))
        
        # Buttons are centered/expanded
        encrypt_btn = ttk.Button(
            action_frame, 
            text="🔒 Encrypt", 
            command=self.on_encrypt
        )
        encrypt_btn.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        decrypt_btn = ttk.Button(
            action_frame, 
            text="🔓 Decrypt", 
            command=self.on_decrypt
        )
        decrypt_btn.pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(10, 0))
        
        # Status Bar
        status_label = ttk.Label(
            main_frame, 
            textvariable=self.status_message, 
            foreground="gray",
            font=("Helvetica", 10)
        )
        status_label.pack(side=tk.BOTTOM, fill=tk.X)

    def browse_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.file_path.set(filename)
            self.status_message.set(f"Selected: {os.path.basename(filename)}")

    def toggle_password_visibility(self):
        if self.show_password.get():
            self.password_entry.configure(show="")
        else:
            self.password_entry.configure(show="*")

    def _validate_inputs(self) -> tuple[str, str, bool]:
        pwd = self.password_entry.get()
        fpath = self.file_path.get()
        
        if not pwd:
            messagebox.showwarning("Input Error", "Please enter a Master Key.")
            return "", "", False
        if not fpath:
            messagebox.showwarning("Input Error", "Please select a file.")
            return "", "", False
        if not os.path.exists(fpath):
            messagebox.showerror("File Error", "Selected file does not exist.")
            return "", "", False
            
        return pwd, fpath, True

    def on_encrypt(self):
        password, filepath, ok = self._validate_inputs()
        if not ok: return
        
        # Run in thread to not freeze UI
        threading.Thread(target=self._run_encrypt, args=(password, filepath)).start()

    def _run_encrypt(self, password, filepath):
        try:
            self.status_message.set("Encrypting...")
            log.info(f"Starting encryption for {filepath}")
            
            with open(filepath, 'rb') as f:
                data = f.read()
            
            # Key Derivation
            key, salt = key_derivation.derive_key(password)
            
            # Encryption
            nonce, ciphertext_with_tag = aes_cipher.encrypt_data(data, key)
            
            # Packing
            packet = file_format.create_packet(salt, nonce, ciphertext_with_tag)
            
            # Write
            out_path = filepath + ".vault"
            
            # Safe overwrite check? "With Great Power..."
            # For now, we just overwrite.
            with open(out_path, 'wb') as f:
                f.write(packet)
                
            log.info(f"Encryption successful: {out_path}")
            self.status_message.set("Encryption Successful!")
            messagebox.showinfo("Success", f"File encrypted successfully:\n{out_path}")
            
            # Clear password for hygiene (though memory still holds it technically until GC)
            # self.password_entry.delete(0, tk.END) # Optional UX choice
            
        except Exception as e:
            log.error(f"Encryption failed: {e}")
            self.status_message.set("Error during encryption.")
            messagebox.showerror("Error", f"An error occurred:\n{str(e)}")

    def on_decrypt(self):
        password, filepath, ok = self._validate_inputs()
        if not ok: return
        
        threading.Thread(target=self._run_decrypt, args=(password, filepath)).start()

    def _run_decrypt(self, password, filepath):
        try:
            self.status_message.set("Decrypting...")
            log.info(f"Starting decryption for {filepath}")
            
            with open(filepath, 'rb') as f:
                file_data = f.read()
            
            # Parse Header
            try:
                salt, nonce, ciphertext_with_tag = file_format.parse_packet(file_data)
            except file_format.FileFormatError:
                raise ValueError("Invalid File Format or Corrupted Header")
            
            # Key Derivation
            key, _ = key_derivation.derive_key(password, salt)
            
            # Decryption
            plaintext = aes_cipher.decrypt_data(ciphertext_with_tag, key, nonce)
            
            # Determine Output Path
            if filepath.endswith(".vault"):
                out_path = filepath[:-6]
            else:
                out_path = filepath + ".decrypted"
            
            # Write Plaintext
            with open(out_path, 'wb') as f:
                f.write(plaintext)
                
            log.info(f"Decryption successful: {out_path}")
            self.status_message.set("Decryption Successful!")
            messagebox.showinfo("Success", f"File decrypted successfully:\n{out_path}")
            
        except InvalidTag:
            # FAIL CLOSED
            log.warning("Decryption failed: Invalid Tag (Wrong Password or Tampered File)")
            self.status_message.set("Decryption Failed")
            messagebox.showerror("Decryption Failed", "Invalid Master Key or File is Corrupted.")
            
        except Exception as e:
            logger.secure_log_error(log, "Decryption generic error", e)
            self.status_message.set("Error during decryption.")
            messagebox.showerror("Error", "An unexpected error occurred.")

if __name__ == "__main__":
    app = CryptoVaultApp()
    app.mainloop()
