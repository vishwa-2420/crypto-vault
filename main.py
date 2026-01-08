import sys
import os

# Ensure the current directory is in the path so we can import packages
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    from ui.app import CryptoVaultApp
except ImportError as e:
    print(f"Error importing app: {e}")
    sys.exit(1)

def main():
    app = CryptoVaultApp()
    app.mainloop()

if __name__ == "__main__":
    main()
