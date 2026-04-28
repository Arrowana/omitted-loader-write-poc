# Omitted Loader Write

Minimal Pinocchio + LiteSVM test setup for inspecting whether a censored
program-buffer write can corrupt a normal authorization check while leaving a
valid ELF.

The current example models a protocol-fee withdrawal. The program expects a
config account owned by a trusted program id, checks the first 4-byte nonce
version tag, and reads the authority field from that account data at offset 8.
The LiteSVM test creates that account as a real durable nonce account through
the system program. If the trusted owner id in read-only data is left as zero
bytes, the initialized nonce account can pass the owner check, and the
const-derived protocol-fee PDA is drained to the signing authority through a
system transfer.

## Run

```sh
cargo build-sbf -- -p protocol
cargo test -p protocol
```

The test computes the Solana CLI upgradeable-loader write chunk size and locates
the trusted owner id emitted by the unoptimized Pinocchio program. The exploit
test now zeros the whole loader write chunk containing that id, matching the
"initial buffer is zero, one write is omitted" model.

Current layout:

* loader write chunk size: 1012
* release profile: `opt-level = 0`, `lto = false`; this is deliberately
  unoptimized to force the trusted program id to remain as a readable object in
  `.rodata`. Similar `.rodata` program-id materialization has been observed in
  Anchor account checks, but it is otherwise hard to reproduce in a minimal
  program because LLVM tends to inline, fold, or split constants.
* trusted owner trait: `Owner::owner() -> &'static Address`
* trusted `static Address` program id: emitted as a contiguous 32-byte object
  in `.rodata` at `0x5035`
* censored loader write: `0x4f10..0x5304`, 1012 bytes, spanning `.rodata`
  and `.data.rel.ro` but staying out of `.text`, dynamic metadata, and
  relocation tables
* no artificial read-only catalog or chunk padding is used
* protocol fee PDA: computed at compile time with `const-crypto` and used as
  the `from` account for the system transfer
* the protocol fee seed is copied from the shared const onto the stack, so the
  seed string and PDA bytes are not contiguous bytes in the omitted ELF chunk
* optimized builds are not expected to preserve this exact representation; LLVM
  may fold the same value into immediates or split it into smaller copies

## ELF Layout

Current section order by file offset:

| Region | Offset | Size | End | Flags | Notes |
| --- | ---: | ---: | ---: | --- | --- |
| ELF header + program headers | `0x0000` | `0x0120` | `0x0120` | metadata | Must remain valid for load. |
| `.text` | `0x0120` | `0x4cf8` | `0x4e18` | `AX` | Executable SBPF. Zero bytes here fail verification/load. |
| `.rodata` | `0x4e18` | `0x0288` | `0x50a0` | `AMS` | Read-only constants/string data; trusted program id starts at `0x5035`. |
| `.data.rel.ro` | `0x50a0` | `0x02b8` | `0x5358` | `WA` | Relocation-backed read-only-after-load data. |
| `.dynamic` | `0x5358` | `0x00b0` | `0x5408` | `WA` | Dynamic table. |
| `.dynsym` | `0x5408` | `0x00c0` | `0x54c8` | `A` | Dynamic symbols. |
| `.dynstr` | `0x54c8` | `0x0052` | `0x551a` | `A` | Dynamic string table. |
| alignment padding | `0x551a` | `0x0006` | `0x5520` | padding | Zero already. |
| `.rel.dyn` | `0x5520` | `0x0530` | `0x5a50` | `A` | Relocations. |
| `.shstrtab` | `0x5a50` | `0x0048` | `0x5a98` | non-alloc | Section-name strings. |
| section headers | `0x5a98` | `0x0240` | `0x5cd8` | metadata | Not mapped in a load segment, but still part of the ELF file. |

Current program headers:

| Segment | Offset | Size | End | Flags | Sections |
| --- | ---: | ---: | ---: | --- | --- |
| `LOAD` | `0x0120` | `0x4cf8` | `0x4e18` | `R E` | `.text` |
| `LOAD` | `0x4e18` | `0x0540` | `0x5358` | `RW` | `.rodata`, `.data.rel.ro` |
| `LOAD` | `0x5408` | `0x0648` | `0x5a50` | `R` | `.dynsym`, `.dynstr`, `.rel.dyn` |
| `DYNAMIC` | `0x5358` | `0x00b0` | `0x5408` | `RW` | `.dynamic` |

This is intentionally an unoptimized build for the proof-of-concept. The point is
not that a static owner id is guaranteed to live in `.rodata`; it is that if a
program does ship with security-relevant read-only data there, an omitted loader
write can leave those bytes zero while the rest of the ELF remains structurally
valid.

One related observation from Anchor programs: the initial account owner/id check
after entrypoint has been observed to compare against a program id materialized
in `.rodata`. If that expected id is left zero, introducing a denial-of-service
is straightforward because legitimate accounts stop matching. Introducing a
loss-of-safety condition is harder: the zeroed value also has to be accepted by
some attacker-controlled or system-owned account layout that then reaches a
sensitive action.
