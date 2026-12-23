#!/usr/bin/env python3
"""External QUIC interoperability test using aioquic (RFC 9000/9001/9221).

Connects to the Crystal QUIC::Server echo server, completes a TLS 1.3 handshake
with ALPN "echo", exchanges payloads over bidirectional streams, and verifies
an exact byte-for-byte echo.
"""

import argparse
import asyncio
import ssl
import sys

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration


async def run_interop(host: str, port: int, timeout: float) -> None:
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["echo"],
    )
    configuration.verify_mode = ssl.CERT_NONE

    payloads = [
        b"Hello from aioquic interop test!",
        b"Second bidirectional stream payload: 0123456789abcdef",
    ]

    async with connect(host, port, configuration=configuration) as client:
        negotiated_alpn = getattr(client._quic.tls, "alpn_negotiated", None)
        if negotiated_alpn != "echo":
            raise AssertionError(
                f"Expected negotiated ALPN 'echo', got {negotiated_alpn!r}"
            )
        print(f"Handshake succeeded with ALPN={negotiated_alpn!r}")

        for index, payload in enumerate(payloads, start=1):
            reader, writer = await client.create_stream()
            writer.write(payload)
            writer.write_eof()

            response = await asyncio.wait_for(reader.read(), timeout=timeout)
            if response != payload:
                raise AssertionError(
                    f"Stream {index} echo mismatch: expected {payload!r}, got {response!r}"
                )
            print(f"Stream {index} echoed {len(response)} bytes accurately")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run aioquic interop test against Crystal QUIC::Server"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Server host")
    parser.add_argument("--port", type=int, default=14433, help="Server UDP port")
    parser.add_argument(
        "--timeout", type=float, default=10.0, help="Per-operation timeout in seconds"
    )
    args = parser.parse_args()

    try:
        asyncio.run(
            asyncio.wait_for(
                run_interop(args.host, args.port, args.timeout),
                timeout=args.timeout * 2,
            )
        )
    except Exception as exc:
        print(f"Interop test failed: {exc}", file=sys.stderr)
        return 1

    print("PASS: aioquic <-> Crystal QUIC::Server interop succeeded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
