"""The aioquic half of the interoperability test; see tools/support/interop.cr.

    interop_aioquic.py server HOST PORT CERTIFICATE KEY [--retry]
    interop_aioquic.py client HOST PORT CA_CERTIFICATE SERVER_NAME

The client fails with an exception at the first check that fails.
"""

import argparse
import asyncio
import copy

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.asyncio.client import connect
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import QuicProtocolVersion

ALPN = "quic-interop"
RESET_CODE = 7
STOP_CODE = 9
CLOSE_CODE = 42
CLOSE_REASON = "told to"
STREAMS = 4
STREAM_SIZE = 500_000


def payload(size: int, seed: int) -> bytes:
    return bytes(
        ((i * 31) ^ (i >> 8) ^ (i >> 16) ^ seed) & 0xFF for i in range(size)
    )


class ServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._started: set[int] = set()
        self._echoes: set[int] = set()
        self._floods: set[int] = set()
        self._waiting: set[int] = set()

    def quic_event_received(self, event) -> None:
        if isinstance(event, events.StreamDataReceived):
            self._stream_data(event.stream_id, event.data, event.end_stream)
        elif isinstance(event, events.DatagramFrameReceived):
            self._quic.send_datagram_frame(event.data)
        elif isinstance(event, events.StreamReset):
            if event.stream_id in self._waiting:
                self._report(f"reset {event.error_code}")
        elif isinstance(event, events.StopSendingReceived):
            if event.stream_id in self._floods:
                self._quic.reset_stream(event.stream_id, event.error_code)
                self._report(f"stop {event.error_code}")
        elif isinstance(event, events.HandshakeCompleted):
            print(
                f"CONNECTED alpn={event.alpn_protocol} resumed={event.session_resumed} "
                f"early={event.early_data_accepted}",
                flush=True,
            )
        elif isinstance(event, events.ConnectionTerminated):
            print(f"CLOSED {event.error_code} {event.reason_phrase}", flush=True)

    def _report(self, text: str) -> None:
        stream_id = self._quic.get_next_available_stream_id(is_unidirectional=True)
        self._quic.send_stream_data(stream_id, text.encode(), True)

    def _stream_data(self, stream_id: int, data: bytes, end: bool) -> None:
        if stream_id not in self._started and data:
            self._started.add(stream_id)
            command, data = data[:1], data[1:]
            if command == b"E":
                self._echoes.add(stream_id)
            elif command == b"R":
                self._quic.reset_stream(stream_id, RESET_CODE)
            elif command == b"S":
                self._quic.stop_stream(stream_id, STOP_CODE)
            elif command == b"T":
                self._floods.add(stream_id)
                self._quic.send_stream_data(stream_id, bytes(10_000_000))
            elif command == b"W":
                self._waiting.add(stream_id)
                self._quic.send_stream_data(stream_id, b"w")
            elif command == b"C":
                self._quic.close(error_code=CLOSE_CODE, reason_phrase=CLOSE_REASON)
            else:
                raise ValueError(f"unknown command {command!r}")
        if stream_id in self._echoes:
            self._quic.send_stream_data(stream_id, data, end)


async def run_server(args: argparse.Namespace) -> None:
    configuration = QuicConfiguration(
        is_client=False, alpn_protocols=[ALPN], max_datagram_frame_size=65535
    )
    configuration.load_cert_chain(args.certificate, args.key)
    tickets = {}
    await serve(
        args.host,
        args.port,
        configuration=configuration,
        create_protocol=ServerProtocol,
        session_ticket_fetcher=lambda label: tickets.pop(label, None),
        session_ticket_handler=lambda ticket: tickets.update({ticket.ticket: ticket}),
        retry=args.retry,
    )
    print("READY", flush=True)
    await asyncio.Event().wait()


class ClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.received: dict[int, bytearray] = {}
        self.log: list[events.QuicEvent] = []
        self._changed = asyncio.Event()

    def quic_event_received(self, event) -> None:
        if isinstance(event, events.StreamDataReceived):
            self.received.setdefault(event.stream_id, bytearray()).extend(event.data)
            if not event.end_stream:
                return
        self.log.append(event)
        self._changed.set()

    async def wait_for(self, matches):
        """Waits for an event for which the function returns true."""
        async with asyncio.timeout(30):
            while True:
                for event in self.log:
                    if matches(event):
                        return event
                self._changed.clear()
                await self._changed.wait()

    async def wait_event(self, kind, **attributes):
        """Waits for an event with the given attributes."""
        return await self.wait_for(
            lambda event: isinstance(event, kind)
            and all(getattr(event, name) == value for name, value in attributes.items())
        )

    def command(self, data: bytes, end: bool = True) -> int:
        stream_id = self._quic.get_next_available_stream_id()
        self._quic.send_stream_data(stream_id, data, end)
        self.transmit()
        return stream_id

    async def report(self) -> bytes:
        """Returns what the server says on a stream of its own."""

        def is_report(event) -> bool:
            return isinstance(event, events.StreamDataReceived) and event.stream_id % 4 == 3

        event = await self.wait_for(is_report)
        self.log.remove(event)
        return bytes(self.received.pop(event.stream_id))

    async def check_echo(self, stream_id: int, data: bytes) -> None:
        await self.wait_event(events.StreamDataReceived, stream_id=stream_id)
        assert self.received[stream_id] == data, f"echo of stream {stream_id} differs"


async def run_client(args: argparse.Namespace) -> None:
    base = QuicConfiguration(
        alpn_protocols=[ALPN],
        server_name=args.server_name,
        max_datagram_frame_size=65535,
    )
    base.load_verify_locations(cafile=args.ca)
    tickets, tokens = [], []

    def client(configuration=base, **options):
        return connect(
            args.host,
            args.port,
            configuration=copy.copy(configuration),
            create_protocol=ClientProtocol,
            session_ticket_handler=tickets.append,
            token_handler=tokens.append,
            **options,
        )

    async with client() as protocol:
        payloads = [payload(STREAM_SIZE, seed) for seed in range(STREAMS)]
        streams = [protocol.command(b"E" + data) for data in payloads]
        await asyncio.sleep(0)
        await protocol.check_echo(streams[0], payloads[0])
        protocol._quic.request_key_update()
        for stream_id, data in zip(streams, payloads):
            await protocol.check_echo(stream_id, data)
        await protocol.check_echo(protocol.command(b"Eafter"), b"after")
        # A NAT that forgets the port, and then a deliberate migration.
        for change_id in (False, True):
            if change_id:
                protocol._quic.change_connection_id()
            loop = asyncio.get_running_loop()
            old = protocol._transport
            await loop.create_datagram_endpoint(
                lambda: protocol, local_addr=("0.0.0.0", 0)
            )
            data = payload(100_000, 7)
            await protocol.check_echo(protocol.command(b"E" + data), data)
            old.close()
    print(f"ok transfers {STREAMS} streams of {STREAM_SIZE} bytes, updates keys and changes ports")

    configuration = copy.copy(base)
    configuration.original_version = QuicProtocolVersion.VERSION_2
    async with client(configuration) as protocol:
        await protocol.check_echo(protocol.command(b"Etwo"), b"two")
    print("ok speaks QUIC version 2")

    configuration = copy.copy(base)
    configuration.original_version = 0x1A2A3A4A
    configuration.supported_versions = [0x1A2A3A4A, QuicProtocolVersion.VERSION_1]
    async with client(configuration) as protocol:
        await protocol.check_echo(protocol.command(b"Enegotiated"), b"negotiated")
    print("ok negotiates the version")

    configuration = copy.copy(base)
    configuration.quantum_readiness_test = True
    async with client(configuration) as protocol:
        await protocol.check_echo(protocol.command(b"Elarge"), b"large")
    print("ok connects with a ClientHello of more than one packet")

    async with client() as protocol:
        stream_id = protocol.command(b"R")
        event = await protocol.wait_event(events.StreamReset, stream_id=stream_id)
        assert event.error_code == RESET_CODE
        stream_id = protocol.command(b"S", end=False)
        event = await protocol.wait_event(
            events.StopSendingReceived, stream_id=stream_id
        )
        assert event.error_code == STOP_CODE
        protocol._quic.send_datagram_frame(b"unreliable")
        protocol.transmit()
        event = await protocol.wait_event(events.DatagramFrameReceived)
        assert event.data == b"unreliable"
        stream_id = protocol.command(b"T", end=False)
        await asyncio.sleep(0.1)
        protocol._quic.stop_stream(stream_id, 11)
        protocol.transmit()
        assert await protocol.report() == b"stop 11"
        stream_id = protocol.command(b"W" + bytes(5000), end=False)
        # Until then, a reset would discard the command.
        while not protocol.received.get(stream_id):
            await asyncio.sleep(0.01)
        protocol._quic.reset_stream(stream_id, 12)
        protocol.transmit()
        assert await protocol.report() == b"reset 12"
    print("ok handles RESET_STREAM and STOP_SENDING in both directions, and DATAGRAM")

    async with client() as protocol:
        protocol.command(b"C")
        event = await protocol.wait_event(events.ConnectionTerminated)
        assert (event.error_code, event.reason_phrase) == (CLOSE_CODE, CLOSE_REASON)
        assert event.frame_type is None
    print("ok is told why the server closed the connection")

    assert tickets, "no session ticket"
    configuration = copy.copy(base)
    configuration.session_ticket = tickets[-1]
    configuration.token = tokens[-1] if tokens else b""
    async with client(configuration, wait_connected=False) as protocol:
        await protocol.check_echo(protocol.command(b"Eearly"), b"early")
        event = await protocol.wait_event(events.HandshakeCompleted)
        assert event.session_resumed and event.early_data_accepted
    print("ok resumes the session with early data")

    configuration = copy.copy(base)
    configuration.alpn_protocols = ["other"]
    try:
        async with client(configuration):
            raise AssertionError("connected without a common protocol")
    except ConnectionError:
        pass
    print("ok is refused without a common protocol")
    print("PASSED")


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(required=True)
    server = commands.add_parser("server")
    server.set_defaults(run=run_server)
    client = commands.add_parser("client")
    client.set_defaults(run=run_client)
    for command in (server, client):
        command.add_argument("host")
        command.add_argument("port", type=int)
    server.add_argument("certificate")
    server.add_argument("key")
    server.add_argument("--retry", action="store_true")
    client.add_argument("ca")
    client.add_argument("server_name")
    args = parser.parse_args()
    asyncio.run(args.run(args))


if __name__ == "__main__":
    main()
