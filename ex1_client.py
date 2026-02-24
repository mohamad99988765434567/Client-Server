#!/usr/bin/python3
"""
Simple TCP client for the exercise server.

Usage:
  python Client.py [host] [port]

Behaviour:
- Connects to the specified server (default localhost:1337).
- Prints any received server bytes directly to stdout.
- Reads user input from stdin, sends each non-empty line to the server
  (appending a newline), and stops when the user types "quit" or when the
  connection is closed.
- Server is responsible for all prompts: "User:", "Password:", etc.
"""

import socket
import sys
import select


def recv_until_ready(sock, timeout=0.1):
    """
    Receive all available data from socket without blocking indefinitely.
    Collects data for up to 'timeout' seconds after last packet.
    """
    sock.setblocking(False)
    chunks = []
    
    try:
        while True:
            ready, _, _ = select.select([sock], [], [], timeout)
            if not ready:
                break
            
            try:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            except BlockingIOError:
                break
    finally:
        sock.setblocking(True)
    
    return b''.join(chunks)


def main():
    args = sys.argv

    # Argument handling:
    # 0 args → default host + default port
    # 1 arg  → host only, default port
    # 2 args → host + port
    if len(args) == 1:
        host = "localhost"
        port = 1337
    elif len(args) == 2:
        host = args[1]
        port = 1337
    elif len(args) == 3:
        host = args[1]
        try:
            port = int(args[2])
        except ValueError:
            print("Port must be an integer.")
            return
    else:
        print("Usage: Client.py [host] [port]")
        return

    # Create TCP socket and connect to server
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect((host, port))
    except Exception as e:
        print(f"Failed to connect to {host}:{port} — {e}")
        return

    try:
        # First receive: greeting + initial "User:" prompt
        data = recv_until_ready(client, timeout=0.2)
        if not data:
            # server closed immediately
            return

        # Print whatever the server sent (welcome, User:, etc.)
        print(data.decode(), end='', flush=True)

        # Main loop: read from stdin, send to server, then recv response
        while True:
            line = sys.stdin.readline()
            if line == '':
                # EOF on stdin (Ctrl+Z/Ctrl+D)
                break

            msg = line.rstrip('\n')
            if not msg.strip():
                # ignore empty / whitespace-only lines
                continue

            try:
                # Send the message with newline to the server
                client.sendall((msg + '\n').encode())
            except (BrokenPipeError, ConnectionResetError, OSError) as e:
                print(f"Connection Error: {e}")
                break

            if msg.strip() == "quit":
                # user requested quit; don't wait for further response
                break

            # Wait for server response to this line
            data = recv_until_ready(client, timeout=0.2)
            if not data:
                # server closed connection
                print("protocol violation")
                break

            print(data.decode(), end='', flush=True)

    finally:
        client.close()


if __name__ == "__main__":
    main()