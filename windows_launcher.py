import os
import sys
from pathlib import Path

def main():
    import multiprocessing
    multiprocessing.freeze_support()
    root = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Skylinee" / "VISTA"
    root.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("VISTA_DATA_DIR", str(root))
    os.environ.setdefault("VISTA_INTEL_AUTO", "0")
    if len(sys.argv) == 1:
        sys.argv.append("serve")
    from cli import main as cli_main
    cli_main()

if __name__ == "__main__":
    main()
