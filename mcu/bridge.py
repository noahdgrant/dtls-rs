#!/usr/bin/env python3
"""Carries datagrams between QEMU's serial port and a UDP server: bridge.py <tcp port> <host> <port>.

On the serial port each datagram comes after its length, in two bytes.
"""
import select, socket, sys

listener = socket.create_server(("127.0.0.1", int(sys.argv[1])))
serial, _ = listener.accept()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.connect((sys.argv[2], int(sys.argv[3])))
waiting = b""
while True:
    for ready in select.select([serial, udp], [], [])[0]:
        if ready is serial:
            data = serial.recv(4096)
            if not data:
                sys.exit()
            waiting += data
            while len(waiting) >= 2 and len(waiting) >= 2 + (n := int.from_bytes(waiting[:2])):
                udp.send(waiting[2 : 2 + n])
                print(f"> {n}", flush=True)
                waiting = waiting[2 + n :]
        else:
            try:
                data = udp.recv(4096)
            except ConnectionRefusedError:
                continue
            print(f"< {len(data)}", flush=True)
            serial.sendall(len(data).to_bytes(2) + data)
