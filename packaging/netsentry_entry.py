"""PyInstaller entry point for NetSentry.exe / NetSentryCLI.exe."""
import multiprocessing

from netsentry.__main__ import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
