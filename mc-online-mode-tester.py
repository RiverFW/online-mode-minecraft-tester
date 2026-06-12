"""
Minecraft online/offline mode tester.
"""

import socket, sys, uuid, struct, zlib, json

SERVER_DISCONNECT = 0x00
SERVER_ENCRYPTION_REQUEST = 0x01
SERVER_LOGIN_SUCCESS = 0x02
SERVER_SET_COMPRESSION = 0x03

MESSAGES = {
    'kicked': "Disconnected from server",
    'online_mode_true': "online-mode=true - Authentication required",
    'online_mode_false': "online-mode=false - No authentication required",
}

def encode_varintmc(val):
    res = b''
    while True:
        lsb = val & 0x7F
        val >>= 7
        res += bytes([lsb | (0x80 if val else 0)])
        if val == 0: 
            return res

def read_varintmc_from_socket(socket):
    val = 0
    shift = 0
    while True:
        byte = socket.recv(1)
        if not byte:
            raise ConnectionError("Connection closed during reading the varint")
        byte_val = byte[0]
        val |= (byte_val & 0x7F) << shift
        if not (byte_val & 0x80):
            return val
        shift += 7

def read_varintmc_from_buffer(buffer, offset):
    val = 0
    shift = 0
    while True:
        byte = buffer[offset] 
        offset += 1
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, offset
        shift += 7

def encode_mc_string(str):
    utf8 = str.encode('utf-8')
    return encode_varintmc(len(utf8)) + utf8

def decode_mc_string(buffer, offset):
    length, offset = read_varintmc_from_buffer(buffer, offset)
    str = buffer[offset: offset + length].decode('utf-8', 'replace')
    return str, offset + length

def send_mc_packet(socket, pid, payload):
    body = encode_varintmc(pid) + payload
    socket.send(encode_varintmc(len(body)) + body)

def receive_mc_packet(socket):
    length = read_varintmc_from_socket(socket)
    buffer = b''
    while len(buffer) < length:
        chunk = socket.recv(length - len(buffer))
        if not chunk:
            raise ConnectionError("Closed mid-packet")
        buffer += chunk
    pid, offset = read_varintmc_from_buffer(buffer, 0)
    return pid, buffer[offset:]

def receive_mc_packet_compressed(socket):
    """Read a packet from a connection in post-Set-Compression state."""
    length = read_varintmc_from_socket(socket)
    buffer = b''
    while len(buffer) < length:
        chunk = socket.recv(length - len(buffer))
        if not chunk:
            raise ConnectionError("Closed mid-packet")
        buffer += chunk
    un_length, offset = read_varintmc_from_buffer(buffer, 0)

    if un_length == 0:
        data = buffer[offset:]
    else:
        data = zlib.decompress(buffer[offset:])

    pid, payload_offset = read_varintmc_from_buffer(data, 0)
    return pid, data[payload_offset:]

def fetch_sv_status(host, port):
    s = socket.create_connection((host, port), timeout=5)
    try:
        handshake_payload = (
            encode_varintmc(770)
            + encode_mc_string(host)
            + struct.pack('>H', port) 
            + encode_varintmc(1)
        )
        send_mc_packet(s, 0x00, handshake_payload)
        send_mc_packet(s, 0x00, b'')
        _, resp_data = receive_mc_packet(s)
        json_resp, _ = decode_mc_string(resp_data, 0)
        return json.loads(json_resp)
    finally:
        s.close()

def try_login(host, port, protocol, username="Udkme"):
    s = socket.create_connection((host, port), timeout=10)
    try:
        handshake = (
            encode_varintmc(protocol) 
            + encode_mc_string(host) 
            + struct.pack('>H', port) 
            + encode_varintmc(2)
        )
        send_mc_packet(s, 0x00, handshake)
        login = encode_mc_string(username) + uuid.uuid4().bytes
        send_mc_packet(s, 0x00, login)
        s.settimeout(5)
        pid, payload = receive_mc_packet(s)
        return sv_response(s, pid, payload)
    finally:
        s.close()

    
def sv_response(socket, packetid, payload):
    if packetid == SERVER_DISCONNECT:
        return 'kicked', f"Disconnected"
    
    if packetid == SERVER_ENCRYPTION_REQUEST:
        return 'online_mode_true', "Encryption request received"
    
    if packetid == SERVER_LOGIN_SUCCESS:
        return 'online_mode_false', "Login successed, no authentication was requested"
    
    if packetid == SERVER_SET_COMPRESSION:
        threshold, _ = read_varintmc_from_buffer(payload, 0)
        try:
            next, _ = receive_mc_packet_compressed(socket)
        except Exception as e:
            return f"Set compression(t={threshold}), dead read: {e}"

def main():
    host = sys.argv[1]
    port = int(sys.argv[2])
    print(f"Target : {host}:{port}")
    print("\nPing status...")
    try:
        status = fetch_sv_status(host, port)
        version = status.get('version', {})
        protocol = version.get('protocol', 770)
        print(f"    {version.get('name', '?')} (protocole {protocol})")
    except Exception as e:
        protocol = 770
        print(f"Fail ({e}), fallback protocol {protocol}")

    print(f"\n Offline account login...")
    try:
        response, detail = try_login(host, port, protocol)
        print(f"{response} — {detail}")
        print(f"\n[*] {MESSAGES.get(response, "Unknown response")}")
    except Exception as e:
        print(f"Fail : {e}")

if __name__ == '__main__':
    main()