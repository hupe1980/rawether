//! `Program::new` and `Program::run` against the Linux kernel's own checker and interpreter.
//!
//! A classic-BPF filter can be attached to any socket without a privilege, so this runs wherever
//! the tests run on Linux: programs are generated, the kernel's verdict on each is compared with
//! rawether's, and accepted ones filter datagrams whose delivered length is what they returned.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;

use rawether::bpf::{ACCEPT, Insn, Program, op};

/// A small deterministic generator (xorshift64), so a failure can be reproduced.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }
    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u32) as usize]
    }
}

/// Attach `insns` to `to` without rawether's checks; whether the kernel took them.
fn attach(to: &UnixDatagram, insns: &[Insn]) -> bool {
    let mut raw: Vec<libc::sock_filter> =
        insns.iter().map(|i| libc::sock_filter { code: i.code, jt: i.jt, jf: i.jf, k: i.k }).collect();
    let prog = libc::sock_fprog { len: raw.len() as u16, filter: raw.as_mut_ptr() };
    // SAFETY: `prog` points at `raw`; both outlive the call and the kernel copies them.
    let r = unsafe {
        libc::setsockopt(
            to.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const prog).cast(),
            size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if r < 0 {
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EINVAL));
    }
    r == 0
}

/// Every opcode the kernel knows.
fn known_codes() -> Vec<u16> {
    let mut codes = vec![
        op::LD | op::W | op::LEN,
        op::LD | op::IMM,
        op::LD | op::MEM,
        op::LDX | op::W | op::LEN,
        op::LDX | op::B | op::MSH,
        op::LDX | op::IMM,
        op::LDX | op::MEM,
        op::ST,
        op::STX,
        op::MISC | op::TAX,
        op::MISC | op::TXA,
        op::RET | op::K,
        op::RET | op::A,
        op::ALU | op::NEG,
        op::JMP | op::JA,
    ];
    for size in [op::W, op::H, op::B] {
        codes.extend([op::LD | size | op::ABS, op::LD | size | op::IND]);
    }
    for source in [op::K, op::X] {
        for o in [op::ADD, op::SUB, op::MUL, op::DIV, op::MOD, op::AND, op::OR, op::XOR, op::LSH, op::RSH] {
            codes.push(op::ALU | o | source);
        }
        for o in [op::JEQ, op::JGT, op::JGE, op::JSET] {
            codes.push(op::JMP | o | source);
        }
    }
    codes
}

/// A program that is probably acceptable, or probably not when `wild`.
fn program(r: &mut Random, codes: &[u16], wild: bool) -> Vec<Insn> {
    let len = 1 + r.below(24);
    let mut out = Vec::new();
    // Written first, so that most reads of scratch memory are of a written slot.
    if r.below(2) == 0 {
        out.extend((0..4).map(|k| Insn::new(op::ST, 0, 0, k)));
    }
    for n in 0..len {
        let left = len - n; // instructions after this one, the final return included
        let code = if wild && r.below(8) == 0 { r.next() as u16 & 0x1ff } else { r.pick(codes) };
        let reach = if wild && r.below(8) == 0 { left + 2 } else { left };
        let class = code & 0x07;
        let k = match class {
            op::JMP if code & 0xf0 == op::JA => r.below(reach),
            op::ST | op::STX => r.below(if wild { 18 } else { 4 }),
            op::LD | op::LDX if code & 0xe0 == op::MEM => r.below(if wild { 18 } else { 4 }),
            op::ALU if matches!(code & 0xf0, op::LSH | op::RSH) => r.below(if wild { 34 } else { 32 }),
            op::ALU => r.below(300) + u32::from(!wild),
            op::LD | op::LDX if wild && r.below(8) == 0 => 0xffff_efc0 + r.below(160),
            op::LD | op::LDX => r.below(80),
            _ => r.pick(&[0, 1, 7, 40, 64, 0x8100, ACCEPT, u32::MAX]),
        };
        out.push(Insn::new(code, r.below(reach) as u8, r.below(reach) as u8, k));
    }
    out.push(Insn::new(op::RET | r.pick(&[op::K, op::A]), 0, 0, ACCEPT));
    out
}

/// Threat model T-04.
#[test]
fn the_kernel_and_rawether_accept_the_same_programs() {
    let (_tx, rx) = UnixDatagram::pair().unwrap();
    let (mut r, codes) = (Random(0x5eed_1234_5678_9abc), known_codes());
    // Every code on its own, known or not.
    for code in 0..=0x1ff {
        let p = vec![
            Insn::new(op::ST, 0, 0, 1),
            Insn::new(code, 0, 0, 1),
            Insn::new(op::RET, 0, 0, 1),
            Insn::new(op::RET, 0, 0, 1),
        ];
        assert_eq!(Program::new(p.clone()).is_ok(), attach(&rx, &p), "code {code:#x}");
    }
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..15_000 {
        let p = program(&mut r, &codes, round % 2 == 0);
        let (ours, theirs) = (Program::new(p.clone()), attach(&rx, &p));
        assert_eq!(ours.is_ok(), theirs, "kernel accepts: {theirs}, rawether: {ours:?}, {p:?}");
        if theirs { accepted += 1 } else { refused += 1 }
    }
    assert!(accepted > 1000 && refused > 1000, "accepted {accepted}, refused {refused}");
}

/// Threat model T-04.
#[test]
fn the_kernel_and_rawether_get_the_same_result() {
    let (tx, rx) = UnixDatagram::pair().unwrap();
    rx.set_nonblocking(true).unwrap();
    let (mut r, codes) = (Random(0x0dd_ba11), known_codes());
    let (mut kept, mut cut, mut dropped) = (0, 0, 0);
    let mut buf = [0u8; 256];
    let mut ran = 0;
    while ran < 5_000 {
        let p = program(&mut r, &codes, false);
        let Ok(program) = Program::new(p.clone()) else { continue };
        assert!(attach(&rx, &p), "{p:?}");
        for _ in 0..3 {
            let data: Vec<u8> = (0..=r.below(99)).map(|_| r.next() as u8).collect();
            tx.send(&data).unwrap();
            let got = rx.recv(&mut buf).unwrap_or(0);
            let want = (program.run(&data) as usize).min(data.len());
            assert_eq!(got, want, "kernel {got}, rawether {want}, {p:?} over {data:02x?}");
            match got {
                0 => dropped += 1,
                n if n == data.len() => kept += 1,
                _ => cut += 1,
            }
        }
        ran += 1;
    }
    assert!(kept > 500 && cut > 500 && dropped > 500, "kept {kept}, cut {cut}, dropped {dropped}");
}
