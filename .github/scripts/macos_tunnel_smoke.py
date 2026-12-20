"""Exercise the packaged helper against a local SOCKS5 responder on a macOS VM."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

exe = os.path.abspath(sys.argv[1])
state = Path("/var/run/foxray")
state.mkdir(mode=0o755, exist_ok=True)
env = dict(os.environ, TMPDIR=str(state))
test_ip = "203.0.113.12"
test_ipv6 = "2001:db8::12"


def line(conn):
    with conn.makefile("rb") as reader:
        return reader.readline().decode().strip()


def mock_server(server):
    while True:
        conn, _ = server.accept()
        threading.Thread(target=respond, args=(conn,), daemon=True).start()


def respond(conn):
    with conn, conn.makefile("rb") as reader:
        assert reader.read(1) == b"\x05"
        reader.read(reader.read(1)[0])
        conn.sendall(b"\x05\x00")
        if reader.read(3) != b"\x05\x01\x00":
            return
        atyp = reader.read(1)[0]
        if atyp == 3:
            destination = reader.read(reader.read(1)[0]).decode()
        elif atyp == 1:
            destination = socket.inet_ntoa(reader.read(4))
        else:
            assert atyp == 4
            destination = socket.inet_ntop(socket.AF_INET6, reader.read(16))
        if destination not in (test_ip, test_ipv6) or reader.read(2) != (8080).to_bytes(2, "big"):
            return
        conn.sendall(b"\x05\x00\x00\x01" + bytes(6))
        assert reader.read(4) == b"ping"
        conn.sendall(socket.inet_pton(socket.AF_INET6 if ":" in destination else socket.AF_INET, destination))


def route():
    return subprocess.check_output(["/sbin/route", "-n", "get", test_ip], text=True).split("interface:")[1].split()[0]


with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket() as socks:
    directory = Path(tmp) / "foxhole-rs"
    directory.mkdir()
    socks.bind(("127.0.0.1", 0))
    socks.listen()
    threading.Thread(target=mock_server, args=(socks,), daemon=True).start()
    initial = route()
    for enabled in (False, True):
        path = str(directory / f"{enabled}.sock")
        with socket.socket(socket.AF_UNIX) as control:
            control.bind(path)
            control.listen()
            control.settimeout(20)
            helper = subprocess.Popen([exe, "--tun-helper-ipc", path], env=env)
            try:
                conn, _ = control.accept()
                with conn:
                    conn.settimeout(30)
                    conn.sendall(json.dumps(dict(local=f"127.0.0.1:{socks.getsockname()[1]}",
                        upstream="192.0.2.1:443", bypass=["192.0.2.1/32"],
                        uid=os.getuid(), kill_switch=enabled)).encode() + b"\n")
                    ready = line(conn)
                    assert ready.startswith("READY utun"), ready
                    assert route() == ready.split()[1]
                    for target in (test_ip, test_ipv6):
                        print("Testing", target, "kill switch", enabled, flush=True)
                        with socket.create_connection((target, 8080), timeout=10) as client:
                            client.sendall(b"ping")
                            expected = socket.inet_pton(client.family, target)
                            assert client.makefile("rb").read(len(expected)) == expected
                    conn.shutdown(socket.SHUT_WR)
                    assert line(conn) == "STOPPED"
                assert helper.wait(timeout=20) == 0
            finally:
                if helper.poll() is None:
                    try:
                        helper.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        helper.kill()
                        helper.wait()
                subprocess.run([exe, "--tun-helper-cleanup"], env=env, check=True)
            assert route() == initial
            assert not (state / "pf-token").exists()
