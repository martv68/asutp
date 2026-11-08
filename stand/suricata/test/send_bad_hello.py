"""Отправка некорректных сообщений OPC UA для проверки событий и правил модуля.

Запуск из клиента стенда (там есть сеть ics), из папки stand/:
    docker compose cp suricata/test/send_bad_hello.py opcua-client:/tmp/
    docker compose exec opcua-client python /tmp/send_bad_hello.py

Случаи 1–3 — ошибки формата (события opcua.*), случай 4 — сервисный запрос без
сеанса, на который сервер отвечает ServiceFault (правило на плохой ServiceResult).
"""
import socket
import struct
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "opcua-server"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 4840
URL = b"opc.tcp://opcua-server:4840/"
POLICY_NONE = b"http://opcfoundation.org/UA/SecurityPolicy#None"
NULL = struct.pack("<i", -1)


def ua_string(s: bytes) -> bytes:
    return struct.pack("<i", len(s)) + s


def frame(msg_type: bytes, body: bytes) -> bytes:
    return msg_type + b"F" + struct.pack("<I", 8 + len(body)) + body


def hello(recv: int, send: int) -> bytes:
    body = struct.pack("<IIIII", 0, recv, send, 0, 0) + ua_string(URL)
    return frame(b"HEL", body)


def request_header(handle: int) -> bytes:
    # AuthenticationToken = null (двухбайтовый NodeId 0): сеанса нет.
    return (
        b"\x00\x00"
        + b"\x00" * 8            # Timestamp
        + struct.pack("<I", handle)
        + struct.pack("<I", 0)   # ReturnDiagnostics
        + NULL                   # AuditEntryId
        + struct.pack("<I", 10000)  # TimeoutHint
        + b"\x00\x00\x00"        # AdditionalHeader: пустой ExtensionObject
    )


def open_secure_channel() -> bytes:
    body = (
        struct.pack("<I", 0)     # SecureChannelId
        + ua_string(POLICY_NONE)
        + NULL + NULL            # SenderCertificate, ReceiverCertificateThumbprint
        + struct.pack("<II", 1, 1)   # SequenceNumber, RequestId
        + b"\x01\x00" + struct.pack("<H", 446)   # OpenSecureChannelRequest
        + request_header(1)
        + struct.pack("<III", 0, 0, 1)   # ClientProtocolVersion, RequestType=Issue, SecurityMode=None
        + NULL                   # ClientNonce
        + struct.pack("<I", 3_600_000)   # RequestedLifetime
    )
    return frame(b"OPN", body)


def channel_and_token(opn_response: bytes) -> tuple[int, int]:
    """SecureChannelId и TokenId из ответа OpenSecureChannel сервера asyncua."""
    channel_id = struct.unpack_from("<I", opn_response, 8)[0]
    pos = 12
    for _ in range(3):           # SecurityPolicyUri, SenderCertificate, Thumbprint
        length = struct.unpack_from("<i", opn_response, pos)[0]
        pos += 4 + max(length, 0)
    pos += 8                     # SequenceNumber, RequestId
    pos += 4                     # NodeId ответа (четырёхбайтовый)
    pos += 8 + 4 + 4             # Timestamp, RequestHandle, ServiceResult
    pos += 1                     # ServiceDiagnostics: пустой DiagnosticInfo
    pos += 4                     # StringTable: пустой массив (asyncua шлёт -1 или 0)
    pos += 3                     # AdditionalHeader
    pos += 4                     # ServerProtocolVersion
    _channel, token_id = struct.unpack_from("<II", opn_response, pos)
    return channel_id, token_id


def read_without_session(channel_id: int, token_id: int) -> bytes:
    read_value_id = (
        b"\x01\x00" + struct.pack("<H", 2259)   # i=2259 ServerStatus.State
        + struct.pack("<I", 13)  # AttributeId = Value
        + NULL                   # IndexRange
        + struct.pack("<H", 0) + NULL   # DataEncoding: пустое QualifiedName
    )
    body = (
        struct.pack("<II", channel_id, token_id)
        + struct.pack("<II", 2, 2)   # SequenceNumber, RequestId
        + b"\x01\x00" + struct.pack("<H", 631)   # ReadRequest
        + request_header(2)
        + struct.pack("<d", 0.0)     # MaxAge
        + struct.pack("<I", 0)       # TimestampsToReturn
        + struct.pack("<i", 1) + read_value_id   # NodesToRead
    )
    return frame(b"MSG", body)


def recv_message(s: socket.socket) -> bytes:
    head = s.recv(8)
    if len(head) < 8:
        return head
    size = struct.unpack_from("<I", head, 4)[0]
    data = head
    while len(data) < size:
        chunk = s.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def send(label: str, *messages: bytes) -> None:
    with socket.create_connection((HOST, PORT), timeout=3) as s:
        for m in messages:
            s.sendall(m)
            try:
                reply = recv_message(s)
            except (socket.timeout, ConnectionError):
                reply = b""
            print(f"{label}: -> {m[:4]!r} {len(m)} байт, <- {reply[:3]!r}")


# 1. Hello с буферами меньше 8192 — событие opcua.buffer_too_small.
send("малые буферы", hello(1024, 1024))

# 2. Мусор после корректного Hello — событие opcua.invalid_header
#    (первое сообщение должно быть настоящим, иначе поток не опознается как OPC UA).
send("битый заголовок", hello(65536, 65536), b"XXXF" + struct.pack("<I", 16) + b"\x00" * 8)

# 3. MessageSize меньше минимального — событие opcua.invalid_message_size.
send("короткий размер", hello(65536, 65536), b"MSGF" + struct.pack("<I", 12) + b"\x00" * 4)

# 4. Read без сеанса: Hello, OpenSecureChannel, затем ReadRequest с пустым
#    AuthenticationToken. Сервер отвечает ServiceFault (type_id 397) с кодом Bad_*
#    (asyncua — Bad_UserAccessDenied, 0x801f0000) — в eve.json у транзакции Read
#    status 0x801f0000, срабатывает правило на opcua.status:>=0x80000000.
with socket.create_connection((HOST, PORT), timeout=3) as s:
    s.sendall(hello(65536, 65536))
    ack = recv_message(s)
    s.sendall(open_secure_channel())
    opn = recv_message(s)
    channel_id, token_id = channel_and_token(opn)
    s.sendall(read_without_session(channel_id, token_id))
    reply = recv_message(s)
    type_id = struct.unpack_from("<H", reply, 26)[0] if len(reply) >= 44 else None
    status = struct.unpack_from("<I", reply, 40)[0] if len(reply) >= 44 else None
    print(
        f"Read без сеанса: <- {ack[:3]!r}, <- {opn[:3]!r} channel={channel_id} token={token_id}, "
        f"<- {reply[:3]!r} type_id={type_id} status={status:#010x}" if status is not None
        else f"Read без сеанса: <- {reply!r}"
    )
