#!/usr/bin/python3
"""
-------------------------------------------------------------------------------
                            TCP Protocol
-------------------------------------------------------------------------------

This program implements a simple line-based TCP protocol between client and
server. Communication is strictly text-based, UTF-8 encoded, using '\n' as the
line terminator. The client sends one command per line, and the server responds
with exactly one response per command (except during login, where multiple
prompts are exchanged).

GENERAL RULES
-------------
1. All messages are ASCII/UTF-8 text.
2. Each message sent by client or server ends with '\n'.
3. The server is fully responsible for sending all prompts:
     - "Welcome! Please log in."
     - "User:"
     - "Password:"
4. The client never prints its own prompts. It only prints what the server sends.
5. The connection is closed immediately on protocol violation.

LOGIN PHASE
-----------
Upon connection, the server sends:

    Welcome! Please log in.
    User:

Client must send a username:

    <username>\n

Possible server responses:

    - "<name> is not found\nUser:"        (unknown user → retry username)
    - "Password:\n"                       (valid user → enter password)

Then client sends:

    <password>\n

Server responds:

    - "wrong password\nUser:"             (wrong password → restart login)
    - "Hi <username>, good to see you\n"  (successful login)

After successful login, the client enters command mode.

COMMAND PHASE
-------------
After login, each line sent by the client is interpreted as a protocol command.
Valid commands:

1) Parentheses check
   ------------------
   Syntax:
        parentheses: <string>

   Allowed characters in <string>: only '(' and ')'

   Server responses:
        "the parentheses are balanced:yes\n"
        "the parentheses are balanced:no\n"
        "error: invalid input\n"

   Notes:
      - Any other character in <string> → error (no disconnect).
      - Wrong command name → protocol violation → disconnect.

2) LCM command
   ------------
   Syntax:
        lcm: <int1> <int2>

   Server response:
        "<result>\n"

   Errors:
        - Non-integer arguments      → "error: invalid input\n"
        - Wrong number of arguments  → "error: invalid input\n"

3) Caesar cipher
   --------------
   Syntax:
        caesar: <plaintext> <shift>

   Rules:
        - <shift> must be an integer.
        - <plaintext> must be a single English word (A–Z/a–z only, no spaces).
        - Output is always lowercase.

   Server responses:
        "the ciphertext is: <encoded_text>\n"
        "error: invalid input\n"

   Notes:
        - Invalid plaintext characters → error (but connection remains open).
        - Wrong command format         → error (no disconnect).

4) Quit
   -----
   Syntax:
        quit

   Action:
        - Server closes the connection immediately.

PROTOCOL VIOLATIONS
-------------------
If the client sends **any command that does not match**:

    - parentheses:
    - lcm:
    - caesar:
    - quit


The server immediately closes the connection without sending further messages.

CONNECTION CLOSURE
------------------
The connection is closed when:
    - The client sends "quit".
    - The server detects a protocol violation.
    - The client disconnects unexpectedly.
-------------------------------------------------------------------------------
"""

import sys
import socket
import select
import math

DEFAULT_PORT = 1337


# ---------- helpers ----------

def load_users(path: str) -> dict:
    """
    load tab-delimited users file: <username>\t<password>
    returns dict {username: password}
    """
    users = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) != 2:
                # fallback if someone used spaces instead of tab
                parts = line.split()
            if len(parts) == 2:
                user, pwd = parts
                users[user] = pwd
    return users


def parentheses_balanced(s: str) -> bool:
    if s == "":
        return True
    stack = []
    pairs = {')': '('}

    for ch in s:
        if ch == "(":
            stack.append(ch)
        elif ch == ")":
            if not stack or stack[-1] != pairs[ch]:
                return False
            stack.pop()
    return not stack


def lcm(a: int, b: int) -> int:
    return math.lcm(a, b)


def caesar_encode(text: str, shift: int) -> str:
    # logic: only letters allowed
    for c in text:
        if not (("a" <= c <= "z") or ("A" <= c <= "Z")):
            return "error: invalid input"

    def shift_char(c: str) -> str:
        if "a" <= c <= "z":
            return chr((ord(c) - ord("a") + shift) % 26 + ord("a"))
        if "A" <= c <= "Z":
            return chr((ord(c) - ord("A") + shift) % 26 + ord("A"))
        return c

    return "".join(shift_char(c) for c in text).lower()


# ---------- main server ----------

def main():
    args = sys.argv

    # Must always have users file
    if len(args) == 1:
        print(f"Usage: {args[0]} users_file [port]")
        sys.exit(1)

    users_file = args[1]

    # No port given → use default
    if len(args) == 2:
        port = DEFAULT_PORT
    # Port given
    elif len(args) == 3:
        try:
            port = int(args[2])
        except ValueError:
            print("Port must be an integer.")
            sys.exit(1)
    else:
        print(f"Usage: {args[0]} users_file [port]")
        sys.exit(1)

    users = load_users(users_file)

    # listening socket
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", port))
    server.listen()
    server.setblocking(False)

    print(f"Server listening on port {port}")

    sockets = [server]
    # per-client state:
    #   sock -> {
    #       "logged_in": bool,
    #       "user": str | None,
    #       "login_step": "username" | "password",
    #       "buffer": str  # partial data until we see '\n'
    #   }
    clients: dict[socket.socket, dict] = {}
    # per-client outgoing buffer: sock -> bytes (not yet fully sent)
    send_buffers: dict[socket.socket, bytes] = {}

    def queue_send(sock: socket.socket, data: bytes) -> None:
        """Append data to this socket's outgoing buffer (non-blocking send)."""
        if sock not in send_buffers:
            send_buffers[sock] = b""
        send_buffers[sock] += data

    def close_client(sock: socket.socket) -> None:
        """Cleanly remove a client socket from all structures."""
        if sock in sockets:
            sockets.remove(sock)
        clients.pop(sock, None)
        send_buffers.pop(sock, None)
        try:
            sock.close()
        except OSError:
            pass

    def process_message(sock: socket.socket, msg: str) -> None:
        """
        Handle a single complete line 'msg' from client 'sock'.
        Implements login + command phase logic.
        """
        state = clients.get(sock)
        if state is None:
            # Already closed / unknown socket
            close_client(sock)
            return

        # ---- login phase ----
        if not state["logged_in"]:
            if (
                msg == "quit" or
                msg.startswith("parentheses:") or
                msg.startswith("lcm:") or
                msg.startswith("caesar:")
            ):
                close_client(sock)
                return
            step = state.get("login_step", "username")
            if step == "username":
                username = msg.strip()
                state["user"] = username
                state["login_step"] = "password"
                queue_send(sock, b"Password:")
                return
            elif step == "password":
                password = msg.strip()
                username = state["user"]
            if username not in users or users[username] != password:
                queue_send(sock, b"Failed to login\n")
                state["user"] = None
                state["login_step"] = "username"
                queue_send(sock, b"User:")
                return
            # success
            state["logged_in"] = True
            hello = f"Hi {username}, good to see you\n"
            queue_send(sock, hello.encode())
            return


        # ---- command phase ----
        # 0) quit
        if msg == "quit":
            close_client(sock)
            return

        # 1) parentheses: X
        if msg.startswith("parentheses:"):
            text = msg[len("parentheses:"):].strip()

            # invalid chars
            if any(c not in "()" for c in text):
                ans = "error: invalid input\n"
                queue_send(sock, ans.encode())
                return

            ans = "the parentheses are balanced:" + (
                "yes" if parentheses_balanced(text) else "no"
            ) + "\n"
            queue_send(sock, ans.encode())
            return

        # 2) lcm: X Y
        if msg.startswith("lcm:"):
            rest = msg[len("lcm:"):].strip()
            parts = rest.split()

            if (
                len(parts) != 2 or
                not all(p.lstrip("-").isdigit() for p in parts)
            ):
                ans = "error: invalid input\n"
                queue_send(sock, ans.encode())
                return

            a, b = map(int, parts)
            res = str(lcm(a, b)) + "\n"
            queue_send(sock, res.encode())
            return

        # 3) caesar: plaintext shift
        if msg.startswith("caesar:"):
            rest = msg[len("caesar:"):].strip()
            parts = rest.rsplit(" ", 1)

            if (
                len(parts) != 2 or
                not parts[1].lstrip("-").isdigit()
            ):
                ans = "error: invalid input\n"
                queue_send(sock, ans.encode())
                return

            plaintext, shift_s = parts
            shift = int(shift_s)

            # NEW SPEC: single English word, letters only, no spaces
            # (no digits, no punctuation, no empty string)
            if (not plaintext) or any(not c.isalpha() for c in plaintext):
                ans = "error: invalid input\n"
                queue_send(sock, ans.encode())
                return

            encoded = caesar_encode(plaintext, shift)
            # if caesar_encode returns error, keep it
            if encoded.startswith("error"):
                ans = encoded + "\n"
            else:
                ans = "the ciphertext is: " + encoded + "\n"
            queue_send(sock, ans.encode())
            return

        # 4) any other command → protocol error → close
        close_client(sock)
        return

    # ---------- main loop ----------

    while True:
        readable, writable, _ = select.select(sockets, sockets, [], None)

        # --- handle readable sockets ---
        for s in readable:
            if s is server:
                # new connection
                try:
                    conn, addr = server.accept()
                except BlockingIOError:
                    continue  # nothing to accept actually
                conn.setblocking(False)
                sockets.append(conn)
                clients[conn] = {
                    "logged_in": False,
                    "user": None,
                    "login_step": "username",
                    "buffer": ""
                }
                send_buffers[conn] = b""
                # Full login text handled by server
                queue_send(conn, b"Welcome! Please log in.\n")
                queue_send(conn, b"User:")
            else:
                # existing client sent data
                try:
                    data = s.recv(4096)
                except (ConnectionResetError, BlockingIOError):
                    data = b""

                if not data:
                    # client closed or error
                    close_client(s)
                    continue

                state = clients.get(s)
                if state is None:
                    # should not happen, but be safe
                    close_client(s)
                    continue

                # append to per-client buffer
                buf = state.get("buffer", "")
                buf += data.decode()
                state["buffer"] = buf

                # process all complete lines
                while "\n" in state["buffer"]:
                    line, rest = state["buffer"].split("\n", 1)
                    state["buffer"] = rest
                    msg = line.strip()
                    if msg == "":
                        continue
                    process_message(s, msg)
                    # if process_message closed the client, stop processing
                    if s not in clients:
                        break

        # --- handle writable sockets (flush send buffers) ---
        for s in writable:
            buf = send_buffers.get(s, b"")
            if not buf:
                continue
            try:
                sent = s.send(buf)
                if sent == 0:
                    # peer closed
                    close_client(s)
                    continue
                send_buffers[s] = buf[sent:]
            except (BlockingIOError, InterruptedError):
                # can't send right now, try later
                continue
            except (BrokenPipeError, ConnectionResetError, OSError):
                # connection is dead
                close_client(s)
                continue


if __name__ == "__main__":
    main()
