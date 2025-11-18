import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinterdnd2 import DND_FILES, TkinterDnD
from PIL import Image, ImageTk
import os
import threading
import sys
from crypto_utils import encrypt_file, decrypt_file, is_encrypted_file

class AESFileProtector(TkinterDnD.Tk):
    def __init__(self):
        super().__init__()
        
        self.title("AES File Protector")
        self.geometry("600x400")
        self.resizable(False, False)
        self.configure(bg='#f0f0f0')
        
        # Set application icon
        self.iconbitmap(default=self._get_icon_path())
        
        # Configure style
        self.style = ttk.Style()
        self.style.configure('TButton', padding=5, font=('Arial', 10))
        self.style.configure('TLabel', background='#f0f0f0', font=('Arial', 10))
        self.style.configure('Header.TLabel', font=('Arial', 12, 'bold'))
        
        self._setup_ui()
        
    def _get_icon_path(self):
        """Get the path to the application icon."""
        try:
            # Try to create a temporary icon file if it doesn't exist
            icon_path = os.path.join(os.path.dirname(__file__), 'icon.ico')
            if not os.path.exists(icon_path):
                from base64 import b64decode
                # This is a simple lock icon in base64 format
                icon_data = b"""AAABAAEAEBAAAAEAIABoBAAAFgAAACgAAAAQAAAAIAAAAAEAIAAAAAAAAAQAABILAAASCwAA"""
                with open(icon_path, 'wb') as f:
                    f.write(b64decode(icon_data))
            return icon_path
        except:
            return None
    
    def _setup_ui(self):
        """Set up the user interface."""
        # Main container
        main_frame = ttk.Frame(self, padding="20")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header
        header = ttk.Label(
            main_frame, 
            text="🔒 AES File Protector", 
            style='Header.TLabel'
        )
        header.pack(pady=(0, 20))
        
        # File selection
        file_frame = ttk.Frame(main_frame)
        file_frame.pack(fill=tk.X, pady=5)
        
        self.file_path = tk.StringVar()
        self.file_entry = ttk.Entry(file_frame, textvariable=self.file_path, width=50)
        self.file_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        browse_btn = ttk.Button(
            file_frame, 
            text="Browse...", 
            command=self._browse_file
        )
        browse_btn.pack(side=tk.RIGHT)
        
        # Drag and drop support
        self.drop_label = ttk.Label(
            main_frame, 
            text="or drag & drop file here",
            foreground="gray"
        )
        self.drop_label.pack(pady=10)
        
        # Password frame
        pass_frame = ttk.Frame(main_frame)
        pass_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(pass_frame, text="Password:").pack(side=tk.LEFT, padx=(0, 5))
        
        self.password_var = tk.StringVar()
        self.password_entry = ttk.Entry(
            pass_frame, 
            textvariable=self.password_var, 
            show="•",
            width=30
        )
        self.password_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        # Buttons frame
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(pady=20)
        
        self.encrypt_btn = ttk.Button(
            btn_frame,
            text="Encrypt File",
            command=lambda: self._process_file('encrypt'),
            style='Accent.TButton'
        )
        self.encrypt_btn.pack(side=tk.LEFT, padx=5)
        
        self.decrypt_btn = ttk.Button(
            btn_frame,
            text="Decrypt File",
            command=lambda: self._process_file('decrypt'),
            style='Accent.TButton'
        )
        self.decrypt_btn.pack(side=tk.LEFT, padx=5)
        
        # Status label
        self.status_var = tk.StringVar()
        self.status_label = ttk.Label(
            main_frame, 
            textvariable=self.status_var,
            foreground="green"
        )
        self.status_label.pack(pady=10)
        
        # Progress bar
        self.progress = ttk.Progressbar(
            main_frame, 
            orient=tk.HORIZONTAL, 
            length=400, 
            mode='indeterminate'
        )
        
        # Configure drag and drop
        self.drop_target_register(DND_FILES)
        self.dnd_bind('<<Drop>>', self._on_drop)
        self.file_entry.drop_target_register(DND_FILES)
        self.file_entry.dnd_bind('<<Drop>>', self._on_drop)
        
        # Auto-detect file type
        self.file_path.trace_add('write', self._update_ui_state)
        
        # Set focus to password field
        self.password_entry.focus_set()
        
        # Set custom button style for better appearance
        self.style.configure('Accent.TButton', background='#4a90e2', foreground='white')
        
        # Initialize UI state
        self._update_ui_state()
    
    def _browse_file(self):
        """Open file dialog to select a file."""
        file_path = filedialog.askopenfilename()
        if file_path:
            self.file_path.set(file_path)
    
    def _on_drop(self, event):
        """Handle file drop event."""
        # Clean up the file path from the drop event
        file_path = event.data.strip('{}')
        if sys.platform.startswith('win'):
            file_path = file_path.replace('/', '\\')
        self.file_path.set(file_path)
    
    def _update_ui_state(self, *args):
        """Update UI elements based on current state."""
        file_path = self.file_path.get()
        is_encrypted = False
        
        if file_path and os.path.isfile(file_path):
            is_encrypted = is_encrypted_file(file_path)
        
        # Update button states
        self.encrypt_btn['state'] = 'normal' if file_path and not is_encrypted else 'disabled'
        self.decrypt_btn['state'] = 'normal' if file_path and is_encrypted else 'disabled'
        
        # Update status
        if not file_path:
            self.status_var.set("")
        elif is_encrypted:
            self.status_var.set("Encrypted file selected. Ready to decrypt.")
        else:
            self.status_var.set("File selected. Ready to encrypt.")
    
    def _process_file(self, action):
        """Process the file with the given action (encrypt/decrypt)."""
        file_path = self.file_path.get()
        password = self.password_var.get()
        
        if not file_path:
            messagebox.showerror("Error", "Please select a file first.")
            return
            
        if not os.path.isfile(file_path):
            messagebox.showerror("Error", f"File not found: {file_path}")
            return
            
        if not password:
            messagebox.showerror("Error", "Please enter a password.")
            self.password_entry.focus_set()
            return
        
        # Disable UI during processing
        self._set_ui_state(False)
        self.progress.pack(pady=10)
        self.progress.start()
        
        # Run in a separate thread to keep UI responsive
        def process():
            try:
                if action == 'encrypt':
                    output_file = encrypt_file(file_path, password)
                    message = f"File encrypted successfully!\nSaved as: {output_file}"
                else:  # decrypt
                    output_file = decrypt_file(file_path, password)
                    message = f"File decrypted successfully!\nSaved as: {output_file}"
                
                self.after(0, self._show_success, message, output_file)
                
            except Exception as e:
                self.after(0, self._show_error, f"Error: {str(e)}")
            finally:
                self.after(0, self._processing_complete)
        
        threading.Thread(target=process, daemon=True).start()
    
    def _set_ui_state(self, enabled):
        """Enable or disable UI elements."""
        state = 'normal' if enabled else 'disabled'
        self.encrypt_btn['state'] = state
        self.decrypt_btn['state'] = state
        self.file_entry['state'] = state
        self.password_entry['state'] = state
    
    def _processing_complete(self):
        """Clean up after processing is complete."""
        self.progress.stop()
        self.progress.pack_forget()
        self._set_ui_state(True)
    
    def _show_success(self, message, output_file):
        """Show success message and open file location."""
        self.status_var.set("Operation completed successfully!")
        
        # Ask if user wants to open the file location
        if messagebox.askyesno("Success", f"{message}\n\nOpen file location?"):
            try:
                import subprocess
                folder = os.path.dirname(output_file)
                if sys.platform == 'win32':
                    os.startfile(folder)
                elif sys.platform == 'darwin':
                    subprocess.Popen(['open', folder])
                else:
                    subprocess.Popen(['xdg-open', folder])
            except Exception as e:
                print(f"Error opening file location: {e}")
    
    def _show_error(self, message):
        """Show error message."""
        self.status_var.set("An error occurred.")
        messagebox.showerror("Error", message)


def main():
    # Enable high DPI awareness on Windows
    try:
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except:
        pass
    
    app = AESFileProtector()
    app.mainloop()

if __name__ == "__main__":
    main()
