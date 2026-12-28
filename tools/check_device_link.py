"""Run a disposable host and signer over a raw pseudo-terminal on Unix."""
import os
import pty
import subprocess
import tempfile
import tty
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "device.test"
        subprocess.run(["go", "test", "-c", "-o", binary, "./pkg/psbtpq"],
                       cwd=root, check=True)
        host, device = pty.openpty()
        try:
            tty.setraw(device)
            for fd in (host, device):
                os.set_blocking(fd, False)
            env = dict(os.environ, DPQ_TEST_PTY_HOST=str(host),
                       DPQ_TEST_PTY_DEVICE=str(device))
            subprocess.run([binary, "-test.run=^TestDeviceSigner$/^Transport$",
                            "-test.v", "-test.timeout=90s"],
                           env=env, pass_fds=(host, device),
                           cwd=root / "pkg/psbtpq", check=True, timeout=100)
        finally:
            os.close(host)
            os.close(device)


if __name__ == "__main__":
    main()
