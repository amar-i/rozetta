"""Network helpers for remote CTF services and source downloads."""

from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from rozetta.core.policy import current
from rozetta.utils.files import LIMIT, artifact


def ssh_exec(
    host: str,
    port: int = 22,
    username: str = "",
    password: str = "",
    private_key: str = "",
    commands: list[str] | str = "",
    send_inputs: list[str] | None = None,
    download: str = "",
    timeout: float = 30,
    combine_stderr: bool = True,
    **kwargs,
) -> str:
    """SSH into a remote host and run commands. Returns full output.

    Use send_inputs for interactive binaries that prompt for user input.
    Use download to SFTP-fetch a remote file path to the session folder
    so it can be analyzed with rozetta's static tools (sets BINARY_PATH).
    """
    if reason := current.get().blocked("ssh_exec"):
        return reason
    try:
        import paramiko
    except ImportError:
        return "[ERROR] paramiko not installed. Run: pip install paramiko"

    if not host:
        return "[ERROR] host is required"
    if not username:
        return "[ERROR] username is required"
    if not password and not private_key:
        return "[ERROR] password or private_key is required"

    # Normalize commands to a list
    if isinstance(commands, str):
        cmd_list = [commands] if commands.strip() else []
    else:
        cmd_list = [c for c in commands if c and c.strip()]

    if not cmd_list:
        return "[ERROR] at least one command is required"

    lines: list[str] = [f"[ssh_exec] {username}@{host}:{port}"]

    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        connect_kwargs: dict = {
            "hostname": host,
            "port": int(port),
            "username": username,
            "timeout": float(timeout),
            "allow_agent": False,
            "look_for_keys": False,
            "banner_timeout": 30,
            "auth_timeout": 30,
        }

        if private_key:
            import io
            pkey = paramiko.RSAKey.from_private_key(io.StringIO(private_key))
            connect_kwargs["pkey"] = pkey
        else:
            connect_kwargs["password"] = password

        client.connect(**connect_kwargs)

        # SFTP download: fetch a remote binary for local static analysis
        if download:
            try:
                sftp = client.open_sftp()
                remote_path = download.strip()
                local_path = artifact(remote_path)
                with sftp.open(remote_path, "rb") as stream:
                    data = stream.read(LIMIT + 1)
                if len(data) > LIMIT:
                    return "[ERROR] Download too large"
                local_path.write_bytes(data)
                sftp.close()
                lines.append(f"[sftp] downloaded {remote_path} → {local_path}")
                lines.append(f"[sftp] local path: {local_path}")
                lines.append(
                    "[sftp] TIP: use this path as the binary for static analysis tools, "
                    "or pass it to write_and_run_script via BINARY_PATH"
                )
            except Exception as e:
                lines.append(f"[sftp ERROR] {type(e).__name__}: {e}")

        if send_inputs:
            # Interactive shell mode: needed when a binary prompts for input
            result = _ssh_interactive(client, cmd_list, send_inputs, timeout)
            lines.append(result)
        else:
            for cmd in cmd_list:
                lines.append(f"\n$ {cmd}")
                try:
                    stdin_, stdout_, stderr_ = client.exec_command(
                        cmd,
                        timeout=float(timeout),
                        get_pty=True,  # allocate PTY so interactive binaries work
                    )
                    stdin_.close()

                    out = stdout_.read(262144).decode("utf-8", errors="replace")
                    err = ""
                    try:
                        err = stderr_.read(262144).decode("utf-8", errors="replace").strip()
                    except Exception:
                        pass

                    exit_status = stdout_.channel.recv_exit_status()

                    if out:
                        lines.append(out.rstrip())
                    if err and err not in out:
                        lines.append(f"[stderr] {err}")
                    if exit_status != 0:
                        lines.append(f"[exit {exit_status}]")

                    if _contains_flag_like(out) or _contains_flag_like(err):
                        lines.append("[STOP] flag-like token found")
                        break

                except Exception as e:
                    lines.append(f"[ERROR running command] {type(e).__name__}: {e}")

        client.close()

    except paramiko.AuthenticationException:
        return f"[ERROR] SSH authentication failed for {username}@{host}:{port} - check credentials"
    except paramiko.SSHException as e:
        return f"[ERROR] SSH error: {e}"
    except TimeoutError:
        return f"[ERROR] Connection to {host}:{port} timed out"
    except Exception as e:
        return f"[ERROR] {type(e).__name__}: {e}"

    return "\n".join(lines)


def _ssh_interactive(
    client,
    cmd_list: list[str],
    send_inputs: list[str],
    timeout: float,
) -> str:
    """Run commands in an interactive PTY shell, feeding send_inputs in sequence."""
    import re as _re

    chan = client.invoke_shell(width=220, height=50)
    chan.settimeout(min(0.5, timeout))
    deadline = time.monotonic() + timeout

    def _drain(wait: float = 0.3) -> str:
        """Read available output for up to `wait` seconds of quiet."""
        chunks: list[bytes] = []
        quiet_since: float | None = None
        while len(chunks) < 64 and time.monotonic() < deadline:
            try:
                data = chan.recv(4096)
                if not data:
                    break
                chunks.append(data)
                quiet_since = None
            except TimeoutError:
                if quiet_since is None:
                    quiet_since = time.monotonic()
                elif time.monotonic() - quiet_since >= wait:
                    break
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        return _re.sub(r"\x1b\[[0-9;]*[mA-Za-z]|\x1b\][^\x07]*\x07|\r", "", raw)

    # Drain login banner
    _drain(wait=1.2)

    output_parts: list[str] = []

    # Run each command; send_inputs are only applied to the LAST command
    for idx, cmd in enumerate(cmd_list):
        is_last = idx == len(cmd_list) - 1
        output_parts.append(f"$ {cmd}")
        chan.send(cmd + "\n")
        time.sleep(0.2)

        if is_last and send_inputs:
            # Interactive: feed inputs one at a time after collecting prompt output
            for inp in send_inputs:
                chunk = _drain(wait=1.0)
                if chunk.strip():
                    output_parts.append(chunk.strip())
                if _contains_flag_like(chunk):
                    output_parts.append("[STOP] flag-like token found")
                    break
                output_parts.append(f"[sent: {inp!r}]")
                chan.send(inp + "\n")
                time.sleep(0.2)
            # Collect final output after last input
            final = _drain(wait=3.0)
            if final.strip():
                output_parts.append(final.strip())
            if _contains_flag_like(final):
                output_parts.append("[STOP] flag-like token found")
        else:
            # Non-interactive: just collect output
            out = _drain(wait=1.0)
            if out.strip():
                output_parts.append(out.strip())
            if _contains_flag_like(out):
                output_parts.append("[STOP] flag-like token found")
                break

    chan.close()
    return "\n".join(output_parts)


def fetch_url(url: str, timeout: int = 15, max_bytes: int = 200_000, save: bool = False, **kwargs) -> str:
    """Fetch text/source from an HTTP(S) URL, optionally saving it locally."""
    if not url.startswith(("http://", "https://")):
        return f"[ERROR] Unsupported URL scheme: {url}"

    if reason := current.get().blocked("fetch_url"):
        return reason
    max_bytes = max(1, min(int(max_bytes), LIMIT))
    request = urllib.request.Request(url, headers={"User-Agent": "ROZETTA/2.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(max_bytes + 1)
            content_type = response.headers.get("content-type", "")
    except urllib.error.HTTPError as e:
        return f"[ERROR] HTTP {e.code} fetching {url}: {e.reason}"
    except urllib.error.URLError as e:
        return f"[ERROR] URL error fetching {url}: {e.reason}"
    except Exception as e:
        return f"[ERROR] Failed to fetch {url}: {type(e).__name__}: {e}"

    truncated = len(data) > max_bytes
    if truncated:
        data = data[:max_bytes]

    parsed = urlparse(url)
    filename = Path(parsed.path).name or "downloaded_content"
    lines = [
        f"[fetch_url] {url}",
        f"Content-Type: {content_type or 'unknown'}",
        f"Bytes: {len(data)}{' (truncated)' if truncated else ''}",
    ]

    if save:
        out_path = artifact(filename)
        out_path.write_bytes(data)
        lines.append(f"Saved to: {out_path}")

    text = data.decode("utf-8", errors="replace")
    lines.append("\n--- content preview ---")
    lines.append(text[:20_000])
    return "\n".join(lines)


def tcp_connect(
    host: str,
    port: int,
    send: str = "",
    timeout: float = 10,
    read_until_timeout: bool = True,
    use_tls: bool = False,
    **kwargs,
) -> str:
    """Connect to a remote TCP service like netcat, optionally send input, and capture output."""
    if reason := current.get().blocked("tcp_connect"):
        return reason
    chunks: list[bytes] = []
    timeout = max(0.2, float(timeout))
    deadline = time.monotonic() + timeout
    try:
        raw_sock = socket.create_connection((host, int(port)), timeout=timeout)
        sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if use_tls else raw_sock
        with sock:
            sock.settimeout(min(0.25, timeout))
            if send:
                _recv_until_quiet(sock, chunks, deadline, quiet_seconds=0.35)
                payload = send.encode()
                if not payload.endswith(b"\n"):
                    payload += b"\n"
                sock.sendall(payload)
                if read_until_timeout:
                    _recv_until_deadline(sock, chunks, deadline)
                else:
                    _recv_until_quiet(sock, chunks, deadline, quiet_seconds=0.2)
            elif read_until_timeout:
                _recv_until_deadline(sock, chunks, deadline)
            else:
                _recv_until_quiet(sock, chunks, deadline, quiet_seconds=0.2)
    except TimeoutError:
        pass
    except Exception as e:
        return f"[ERROR] TCP connection failed for {host}:{port}: {type(e).__name__}: {e}"

    output = b"".join(chunks).decode("utf-8", errors="replace")
    return (
        f"[tcp_connect] {host}:{port}{' TLS' if use_tls else ''}\n"
        f"Sent: {send!r}\n"
        f"--- output ---\n{output if output else '(no output)'}"
    )


def tcp_probe(
    host: str,
    port: int,
    candidates: list[str],
    timeout: float = 5,
    use_tls: bool = False,
    max_candidates: int = 20,
    **kwargs,
) -> str:
    """Try multiple inputs against a TCP service, reconnecting for each candidate."""
    if reason := current.get().blocked("tcp_probe"):
        return reason
    if not candidates:
        return "[ERROR] No candidates supplied."

    lines = [f"[tcp_probe] {host}:{port} candidates={min(len(candidates), max_candidates)}"]
    for candidate in candidates[:max_candidates]:
        result = tcp_connect(
            host=host,
            port=port,
            send=candidate,
            timeout=timeout,
            use_tls=use_tls,
        )
        lines.append(f"\n=== candidate: {candidate!r} ===")
        # Keep each probe compact so one noisy service does not dominate context.
        lines.append(result[:3000])
        flag_context = _extract_flag_context(result)
        if flag_context:
            if flag_context not in result[:3000]:
                lines.append(f"\nFlag context: {flag_context}")
            lines.append("\n[STOP] Flag-like token found; probe stopped early.")
            break
    if len(candidates) > max_candidates:
        lines.append(f"\n... skipped {len(candidates) - max_candidates} additional candidates")
    return "\n".join(lines)


def _recv_available(sock: socket.socket, chunks: list[bytes]) -> None:
    try:
        data = sock.recv(4096)
        if data:
            chunks.append(data)
    except TimeoutError:
        return


def _recv_until_timeout(sock: socket.socket, chunks: list[bytes]) -> None:
    while True:
        try:
            data = sock.recv(4096)
        except TimeoutError:
            break
        if not data:
            break
        chunks.append(data)


def _recv_until_quiet(
    sock: socket.socket,
    chunks: list[bytes],
    deadline: float,
    quiet_seconds: float,
) -> None:
    """Read until the socket is quiet or the total deadline expires."""
    last_data_at: float | None = None
    while len(chunks) < 64 and time.monotonic() < deadline:
        try:
            data = sock.recv(4096)
        except TimeoutError:
            if last_data_at is not None and time.monotonic() - last_data_at >= quiet_seconds:
                break
            continue
        if not data:
            break
        chunks.append(data)
        last_data_at = time.monotonic()


def _recv_until_deadline(sock: socket.socket, chunks: list[bytes], deadline: float) -> None:
    """Read until close, flag-like output, or the total deadline expires."""
    while len(chunks) < 64 and time.monotonic() < deadline:
        try:
            data = sock.recv(4096)
        except TimeoutError:
            continue
        if not data:
            break
        chunks.append(data)
        if _contains_flag_like(b"".join(chunks).decode("utf-8", errors="ignore")):
            break


_FLAG_PREFIXES = (
    # picoCTF / generic
    "picoCTF{", "flag{", "FLAG{", "Flag{",
    # Generic CTF
    "CTF{", "ctf{", "CTFLEARN{",
    # Platform-specific
    "HTB{", "htb{",                        # HackTheBox
    "DUCTF{", "ductf{",                    # DownUnderCTF
    "UTFLAG{", "utflag{",                  # UT Austin
    "BCACTF{", "bcactf{",                  # Baltimore CTF
    "DawgCTF{", "dawgctf{",                # DawgCTF
    "TJCTF{", "tjctf{",                    # TJCTF
    "HSCTF{", "hsctf{",                    # HSCTF
    "uiuctf{", "UIUCTF{",                  # Illinois
    "OFPPT-CTF{",                          # OFPPT
    "WPICTF{",                             # WPI
    "corctf{", "CORCTF{",                  # corCTF
    "inctf{", "INCTF{",                    # InCTF
    "m0leCon{",                            # m0leCon
    "lactf{", "LACTF{",                    # LACTF
    "grey{", "GREY{",                      # GreyCTF
    "bi0s{",                               # bi0sCTF
    "SUS{",                                # SUS CTF
    "rwctf{", "RWCTF{",                    # Real World CTF
    "idek{",                               # idekCTF
    "n00bz{", "N00BZ{",                    # n00bzCTF
    "squ1rrel{",                           # squ1rrelCTF
    "maple{", "MAPLE{",                    # MapleCTF
    "sekai{", "SEKAI{",                    # SekaiCTF
    "acsc{", "ACSC{",                      # Asian Cyber
    "crew{", "CREW{",                      # CrewCTF
    "1337UP{",                             # Intigriti
    "vishwa{",                             # VishwaCTF
    "zh3r0{", "ZH3R0{",                    # zh3r0 CTF
    "wgmy{", "WGMY{",                      # Wargames.MY
    "cybears{",                            # CyberArena
    "OSCTF{", "osctf{",                    # OSCTF
    "TBTL{", "tbtl{",                      # TBTL CTF
    "SDCTF{", "sdctf{",                    # SDCTF
    "BITSCTF{", "bitsctf{",               # BITSCTF
    "SVCTF{", "svctf{",                    # SVCTF
)


def _contains_flag_like(text: str) -> bool:
    return any(p in text for p in _FLAG_PREFIXES)


def _extract_flag_context(text: str) -> str | None:
    import re

    # Build a pattern that matches any known prefix followed by {content}
    prefix_pattern = "|".join(re.escape(p.rstrip("{")) for p in _FLAG_PREFIXES)
    match = re.search(rf"(?:{prefix_pattern})\{{[^}}\r\n]{{1,300}}\}}", text)
    if not match:
        return None
    start = max(0, match.start() - 160)
    end = min(len(text), match.end() + 160)
    return text[start:end].replace("\r", "")
