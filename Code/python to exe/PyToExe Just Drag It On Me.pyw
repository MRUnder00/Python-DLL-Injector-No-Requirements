
import os
import sys
import subprocess
import tempfile
import shutil
import importlib.util
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000


def convert(source):
    temp_dir = None

    try:
        source = os.path.abspath(source)

        if not os.path.isfile(source) or not source.lower().endswith(".py"):
            return

        folder = os.path.dirname(source)

        python = Path(sys.executable)

        if python.name.lower() == "pythonw.exe":
            python = python.with_name("python.exe")

        python = str(python)

        if not os.path.isfile(python):
            return

        if importlib.util.find_spec("PyInstaller") is None:
            result = subprocess.run(
                [python, "-m", "pip", "install", "pyinstaller"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW
            )

            if result.returncode != 0:
                return

        temp_dir = tempfile.mkdtemp(prefix="PyToExe_")

        command = [
            python,
            "-m", "PyInstaller",
            "--onefile",
            "--noconfirm",
            "--clean",
            "--log-level", "ERROR",
            "--distpath", folder,
            "--workpath", os.path.join(temp_dir, "build"),
            "--specpath", temp_dir,
            source
        ]

        subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
            check=True
        )

    except Exception:
        pass

    finally:
        if temp_dir:
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    for source in sys.argv[1:]:
        convert(source)
