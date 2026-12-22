# CTF Pwn Writeups

A collection of Capture The Flag (CTF) Pwn challenges I've solved, documenting vulnerability research, binary exploitation techniques, and exploit development.

The objective of this repository is to document my learning journey in binary exploitation and low-level security.

## Challenges

### 1. Chronicle

- **Category:** Pwn
- **Architecture:** x86-64
- **Techniques:** Use-After-Free, Heap Reuse, Information Disclosure, PIE Bypass, Metadata Forgery, SROP.
- **Exploit:** Python

A heap exploitation challenge involving stale pointers, Scudo allocator behavior, journal metadata manipulation, and control-flow hijacking through a display callback.

[Read Writeup](Chronicle/writeup.md)

### 2. Relay

- **Category:** Pwn
- **Architecture:** x86-64
- **Techniques:** Heap Exploitation, Memory Disclosure, PIE Bypass, libc Leak, Scudo Metadata Manipulation, setcontext.
- **Exploit:** Python

A challenge involving heap memory scanning, address disclosure, secondary allocator metadata manipulation, and execution-context hijacking.

[Read Writeup](Relay/writeup.md)

## Tools and Concepts Learned

- Linux ELF binaries
- GDB and binary analysis
- Heap exploitation
- Scudo allocator
- ASLR and PIE
- libc address leaks
- Use-After-Free
- Return-oriented exploitation
- SROP
- setcontext

## Repository Structure

```text
ctf-pwn-writeups/
├── README.md
├── Chronicle/
│   ├── writeup.md
│   └── chronicle_solve.py
├── Relay/
    ├── writeup.md
    └── relay_solve.py
```

## Disclaimer

These writeups and scripts are intended for educational purposes and authorized CTF environments only.

All challenge materials belong to their respective creators.
