# DTLS with a pre-shared key on a Cortex-M4F

A firmware that measures what `PskClient` takes with `TLS_PSK_WITH_AES_128_CCM_8`: flash, the most heap and stack at each step, and time.
It is for measuring only. Its random numbers are always the same.

[`src/crypto.rs`](src/crypto.rs) is a crypto provider with that one cipher suite, so that no elliptic curve, certificate or AES-GCM is linked. It needs none of `dtls-rs`'s features.

## In QEMU, with both ends on the chip

The heap is that of the client alone, as each end has its own.

```sh
cargo build --release
qemu-system-arm -M mps2-an386 -nographic -serial null -monitor none -icount shift=6 \
  -semihosting-config enable=on,target=native -kernel target/thumbv7em-none-eabihf/release/dtls-psk-mcu
```

With `-icount shift=6` QEMU counts instructions and not cycles: 1.6 ticks are one instruction.

`--no-default-features --features qemu,all-crypto` has all of `dtls-rs`'s cryptography instead.
`--features forged` also shows what forged datagrams make the client keep before the server's answer, which `max_queue_rx_bytes` limits.
`HEAP_KIB` is the size of the heap, 64 unless set.

## In QEMU, with the LwM2M client and a real server

The server has the client `my-device`, with that identity and the key `abababababababababababababababab`, on port 5684. The datagrams go through QEMU's serial port.

```sh
cargo build --release --features lwm2m
python3 bridge.py 7000 127.0.0.1 5684 &
qemu-system-arm -M mps2-an386 -display none -monitor none -serial tcp:127.0.0.1:7000 \
  -semihosting-config enable=on,target=native -kernel target/thumbv7em-none-eabihf/release/dtls-psk-mcu
```

It runs for 25 seconds, in which the server can read and write.

## On an nRF52833

This has been built but not run. Both ends are on the chip, the output is RTT, and the ticks are cycles at 64 MHz.

```sh
HEAP_KIB=48 cargo build --release --no-default-features --features nrf52833,psk-only
probe-rs run --chip nRF52833_xxAA target/thumbv7em-none-eabihf/release/dtls-psk-mcu
```
