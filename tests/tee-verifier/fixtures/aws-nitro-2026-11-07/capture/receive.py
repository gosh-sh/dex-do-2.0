"""Parent side: receive the enclave's framed documents over vsock and store them."""
import socket, struct, sys
from pathlib import Path
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
server = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
server.bind((socket.VMADDR_CID_ANY, 5005)); server.listen(1)
connection, peer = server.accept()
data = b""
while chunk := connection.recv(65536):
    data += chunk
connection.close()
(out / "frames.bin").write_bytes(data)
offset = 0
while offset < len(data):
    (n,) = struct.unpack_from(">I", data, offset); offset += 4
    label = data[offset:offset + n].decode(); offset += n
    status = data[offset]; offset += 1
    (n,) = struct.unpack_from(">I", data, offset); offset += 4
    body = data[offset:offset + n]; offset += n
    (out / (label + (".cbor" if status == 0 else ".error"))).write_bytes(body)
    print(label, status, len(body))
print("peer", peer, "bytes", len(data))
