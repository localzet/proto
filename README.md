# Proto

A custom encrypted transport protocol over UDP, designed for hostile network environments.

## Overview

Proto is a user-space UDP-based transport protocol that provides:

- End-to-end encryption using ChaCha20-Poly1305
- Mutual authentication via pre-shared key
- Multiplexed streams
- Basic reliability with sequence numbers and ACKs
- Traffic obfuscation (padding, jitter, fake packets)
- Configurable parameters

## Architecture

The protocol is layered as follows:

- **Transport**: UDP socket handling
- **Protocol**: Framing, packet types, state machine
- **Crypto**: Key exchange, encryption
- **Streams**: Multiplexed logical streams
- **Congestion**: Loss detection and pacing
- **Obfuscation**: Traffic shaping
- **Config**: Protocol parameters

## Protocol Design

### Packet Types

- `handshake_init`: Client initiates handshake
- `handshake_response`: Server responds
- `data`: Encrypted data packet
- `ack`: Acknowledgment
- `keepalive`: Keep connection alive
- `close`: Close connection

### Handshake

1. Client sends `handshake_init` with ephemeral public key and encrypted auth data
2. Server sends `handshake_response` with ephemeral public key and encrypted auth data
3. Both derive shared secret using X25519 DH
4. Keys derived using HKDF

### Encryption

All packets except handshake envelope are fully encrypted.

## Usage

### Server

```bash
cargo run -- server --bind-addr 127.0.0.1:8080
```

### Client

```bash
cargo run -- client --server-addr 127.0.0.1:8080
```

Data from stdin is forwarded over the encrypted connection.

## Configuration

Configurable via TOML file or CLI flags.

Example config.toml:

```toml
mtu = 1500
packet_size_min = 64
packet_size_max = 1400
encryption_algorithm = "ChaCha20Poly1305"
padding_strategy = "Random"
keepalive_interval = 30
key_rotation_interval = 1000
obfuscation_enabled = true
jitter_range = [0, 100]
fake_packet_probability = 0.01
pre_shared_key = "example_psk_32_bytes_long_key!!"
```

## Building

```bash
cargo build --release
```

## Security Notes

- Uses X25519 for key exchange
- ChaCha20-Poly1305 for AEAD
- Pre-shared key for authentication
- No static fingerprints
- Configurable obfuscation

## Limitations

- Basic reliability (no advanced congestion control)
- No forward secrecy (keys not rotated)
- Experimental implementation