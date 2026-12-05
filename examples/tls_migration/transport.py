"""Loopback TLS fixture and independent OpenSSL probes."""

import argparse
import json
import os
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from contextlib import contextmanager
from pathlib import Path
from queue import Empty, Queue
from threading import Thread

HYBRID = "X25519MLKEM768"
CLASSIC = "X25519"


def openssl_binary():
    configured = os.getenv("OPENSSL_BIN")
    if configured:
        return configured
    binary = shutil.which("openssl")
    if binary:
        return binary
    git_openssl = Path(os.getenv("ProgramFiles", "C:/Program Files")) / "Git/usr/bin/openssl.exe"
    if git_openssl.is_file():
        return str(git_openssl)
    raise RuntimeError("Set OPENSSL_BIN to an OpenSSL 3.5+ executable with hybrid group support.")


class Transport:
    def __init__(self, process, openssl, cert):
        self.process = process
        self.openssl = openssl
        self.cert = cert
        self.messages = Queue()
        Thread(target=self._read_messages, daemon=True).start()
        self.ports = self._receive()

    def _read_messages(self):
        for line in self.process.stdout:
            self.messages.put(line)
        self.messages.put(None)

    def _receive(self):
        try:
            line = self.messages.get(timeout=10)
        except Empty as exc:
            raise RuntimeError("TLS proxy did not answer within ten seconds") from exc
        if line is None:
            raise RuntimeError("TLS proxy stopped before answering")
        return json.loads(line)

    def configure(self, target, profile):
        command = {"target": target, "profile": profile}
        self.process.stdin.write(json.dumps(command) + "\n")
        self.process.stdin.flush()
        if self._receive() != command:
            raise RuntimeError("TLS proxy did not acknowledge the requested profile")

    def probe(self, target):
        result = {}
        for client, groups in [("modern", HYBRID + ":" + CLASSIC), ("legacy", CLASSIC)]:
            run = subprocess.run(
                [self.openssl, "s_client", "-connect", f"127.0.0.1:{self.ports[target]}",
                 "-servername", "localhost", "-verify_hostname", "localhost", "-verify_return_error",
                 "-CAfile", self.cert, "-tls1_3", "-groups", groups, "-brief", "-ign_eof"],
                input=b"GET /document HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                capture_output=True, timeout=10,
            )
            details = run.stderr.decode(errors="replace")
            group = re.search(r"^(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key): (\w+)", details, re.M)
            if (run.returncode or not group or b"HTTP/1.1 200 " not in run.stdout
                    or b"Archive document 42" not in run.stdout):
                raise RuntimeError(f"{target}/{client} TLS or document check failed: {details}")
            result[client] = group[1].upper()
        return result


@contextmanager
def local_transport(folder):
    openssl = openssl_binary()
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Node.js with X25519MLKEM768 support is required")
    cert, key = folder / "cert.pem", folder / "key.pem"
    # Supply a local config so even relocatable OpenSSL builds can issue the fixture certificate.
    config = folder / "req.cnf"
    config.write_text("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n"
                      "[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\n", encoding="ascii")
    subprocess.run([openssl, "req", "-config", config, "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
                    "-keyout", key, "-out", cert], check=True, timeout=10)
    with subprocess.Popen(
        [node, Path(__file__).with_name("proxy.mjs"), cert, key],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8",
    ) as process:
        try:
            yield Transport(process, openssl, cert)
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    profiles = {"classical_only": CLASSIC, "hybrid": HYBRID}
    parser.add_argument("--profile", choices=profiles, default="hybrid")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="tls-probe-") as directory, local_transport(Path(directory)) as transport:
        transport.configure("primary", args.profile)
        observed = transport.probe("primary")
        expected = {"modern": profiles[args.profile], "legacy": CLASSIC}
        if observed != expected:
            parser.exit(1, f"Expected {expected}, observed {observed}\n")
        print(json.dumps({"profile": args.profile, "groups": observed, "document_verified": True}))


if __name__ == "__main__":
    main()
