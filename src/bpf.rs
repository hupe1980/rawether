//! Classic BPF: the in-kernel filter language both backends run.
//!
//! A program is attached before the socket is bound, so a frame the filter rejects never
//! reaches user space. [`Program::ethertypes`] builds the common case; [`Program::new`] takes
//! any program, and [`Program::run`] interprets one, so a filter can be tested without a
//! kernel. The instruction layout is the same on Linux (`struct sock_filter`) and on the BSDs
//! (`struct bpf_insn`).

use std::io;

/// One classic-BPF instruction: `{ code, jt, jf, k }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct Insn {
    /// Opcode: class | size | mode, or class | op | source.
    pub code: u16,
    /// Jump offset when the condition holds, relative to the next instruction.
    pub jt: u8,
    /// Jump offset when the condition fails, relative to the next instruction.
    pub jf: u8,
    /// The constant operand.
    pub k: u32,
}

impl Insn {
    /// An instruction from its four fields.
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
        Insn { code, jt, jf, k }
    }
}

/// Opcode constants, as in `<linux/bpf_common.h>` and `<net/bpf.h>`.
#[allow(missing_docs)]
pub mod op {
    pub const LD: u16 = 0x00;
    pub const LDX: u16 = 0x01;
    pub const ST: u16 = 0x02;
    pub const STX: u16 = 0x03;
    pub const ALU: u16 = 0x04;
    pub const JMP: u16 = 0x05;
    pub const RET: u16 = 0x06;
    pub const MISC: u16 = 0x07;

    pub const W: u16 = 0x00;
    pub const H: u16 = 0x08;
    pub const B: u16 = 0x10;

    pub const IMM: u16 = 0x00;
    pub const ABS: u16 = 0x20;
    pub const IND: u16 = 0x40;
    pub const MEM: u16 = 0x60;
    pub const LEN: u16 = 0x80;
    pub const MSH: u16 = 0xa0;

    pub const ADD: u16 = 0x00;
    pub const SUB: u16 = 0x10;
    pub const MUL: u16 = 0x20;
    pub const DIV: u16 = 0x30;
    pub const OR: u16 = 0x40;
    pub const AND: u16 = 0x50;
    pub const LSH: u16 = 0x60;
    pub const RSH: u16 = 0x70;
    pub const NEG: u16 = 0x80;
    pub const MOD: u16 = 0x90;
    pub const XOR: u16 = 0xa0;

    pub const JA: u16 = 0x00;
    pub const JEQ: u16 = 0x10;
    pub const JGT: u16 = 0x20;
    pub const JGE: u16 = 0x30;
    pub const JSET: u16 = 0x40;

    pub const K: u16 = 0x00;
    pub const X: u16 = 0x08;
    pub const A: u16 = 0x10;

    pub const TAX: u16 = 0x00;
    pub const TXA: u16 = 0x80;
}

/// The largest program the kernel accepts (`BPF_MAXINSNS`).
pub const MAX_INSNS: usize = 4096;

/// How many octets an accepting filter asks the kernel to keep: everything.
pub const ACCEPT: u32 = 0x0004_0000;

/// The two VLAN tag protocol identifiers a filter looks through: 802.1Q and 802.1ad.
const TPIDS: [u16; 2] = [0x8100, 0x88a8];

/// A validated classic-BPF program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    insns: Vec<Insn>,
}

impl Program {
    /// A program from its instructions, for example from `tcpdump -dd`, checked as the Linux
    /// kernel checks it, so that a program accepted here is accepted when the socket opens:
    ///
    /// - 1 to [`MAX_INSNS`] known instructions, the last one `ret k` or `ret a`;
    /// - every jump inside the program;
    /// - no division by a constant zero, no constant shift of 32 or more;
    /// - scratch memory below slot 16, and no slot read that some path leaves unwritten;
    /// - no load at an unknown ancillary offset (`0xffff_f000` and above).
    ///
    /// The error names the instruction.
    pub fn new(insns: Vec<Insn>) -> io::Result<Program> {
        let invalid =
            |why: String| io::Error::new(io::ErrorKind::InvalidInput, format!("BPF program: {why}"));
        if insns.is_empty() || insns.len() > MAX_INSNS {
            return Err(invalid(format!("{} instructions; 1 to {MAX_INSNS} allowed", insns.len())));
        }
        for (pc, i) in insns.iter().enumerate() {
            if let Err(why) = check(*i, insns.len() - pc - 1) {
                return Err(invalid(format!("instruction {pc} {why}")));
            }
        }
        if insns.last().is_some_and(|i| i.code & 0x07 != op::RET) {
            return Err(invalid(String::from("the last instruction must be a return")));
        }
        if let Some(pc) = unwritten_read(&insns) {
            return Err(invalid(format!(
                "instruction {pc} reads scratch memory slot {} before it is written",
                insns[pc].k
            )));
        }
        Ok(Program { insns })
    }

    /// Accept frames whose EtherType is one of `types`, untagged, single-tagged (802.1Q or
    /// 802.1ad) or double-tagged; reject everything else.
    ///
    /// A driver that strips the outer tag into metadata leaves the inner EtherType at offset 12,
    /// which the first test covers, so the program is right whether or not tags are stripped.
    pub fn ethertypes<T: Into<crate::EtherType>>(types: impl IntoIterator<Item = T>) -> io::Result<Program> {
        let types: Vec<u16> = types.into_iter().map(|t| t.into().0).collect();
        let types = types.as_slice();
        if types.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an EtherType filter needs at least one type",
            ));
        }
        // Jumps are relative and eight bits wide, and the longest one grows with the set: 64 types
        // keep it at 200.
        if types.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at most 64 EtherTypes; use Filter::Bpf for more",
            ));
        }
        // Three blocks, for the EtherType at offset 12, behind one tag (16) and behind two (20):
        // `ldh [offset]`, one `jeq` per type to accept, then one per TPID to the next block. After
        // the last block come reject and accept, so a test that fails there falls through.
        let n = types.len();
        let reject = 2 * (1 + n + TPIDS.len()) + 1 + n;
        let accept = reject + 1;
        let jeq = |insns: &[Insn], value: u16, yes: usize, no: Option<usize>| {
            let next = insns.len() + 1;
            let jf = no.map_or(0, |no| no - next);
            Insn::new(op::JMP | op::JEQ | op::K, (yes - next) as u8, jf as u8, u32::from(value))
        };
        let mut insns = Vec::with_capacity(accept + 1);
        for offset in [12, 16, 20] {
            insns.push(Insn::new(op::LD | op::H | op::ABS, 0, 0, offset));
            for &t in types {
                insns.push(jeq(&insns, t, accept, None));
            }
            if offset < 20 {
                let inner = insns.len() + TPIDS.len();
                insns.push(jeq(&insns, TPIDS[0], inner, None));
                insns.push(jeq(&insns, TPIDS[1], inner, Some(reject)));
            }
        }
        insns.push(Insn::new(op::RET | op::K, 0, 0, 0));
        insns.push(Insn::new(op::RET | op::K, 0, 0, ACCEPT));
        Program::new(insns)
    }

    /// The instructions.
    pub fn instructions(&self) -> &[Insn] {
        &self.insns
    }

    /// Run the program over `frame` as the Linux kernel does, and return what it returns: 0 to
    /// drop, otherwise the number of octets to keep.
    ///
    /// A load beyond the end of the frame ends the program with 0, as in the kernel. Linux's
    /// special offsets (`0x8000_0000` and above: ancillary data such as the packet type, and
    /// loads relative to a header) are not modelled and also return 0.
    pub fn run(&self, frame: &[u8]) -> u32 {
        let (mut a, mut x) = (0u32, 0u32);
        let mut mem = [0u32; 16];
        let mut pc = 0usize;
        let len = frame.len() as u32;
        let load = |at: u32, size: u16| -> Option<u32> {
            let at = at as usize;
            match size {
                op::W => {
                    frame.get(at..at.checked_add(4)?).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                }
                op::H => {
                    frame.get(at..at.checked_add(2)?).map(|b| u32::from(u16::from_be_bytes([b[0], b[1]])))
                }
                _ => frame.get(at).map(|&b| u32::from(b)),
            }
        };
        while let Some(&i) = self.insns.get(pc) {
            pc += 1;
            let src = if i.code & op::X == op::X { x } else { i.k };
            match i.code & 0x07 {
                op::LD => {
                    let size = i.code & 0x18;
                    a = match i.code & 0xe0 {
                        op::IMM => i.k,
                        op::ABS => match load(i.k, size) {
                            Some(v) => v,
                            None => return 0,
                        },
                        op::IND => match load(x.wrapping_add(i.k), size) {
                            Some(v) => v,
                            None => return 0,
                        },
                        op::MEM => mem[(i.k & 15) as usize],
                        op::LEN => len,
                        _ => return 0,
                    };
                }
                op::LDX => {
                    x = match i.code & 0xe0 {
                        op::IMM => i.k,
                        op::MEM => mem[(i.k & 15) as usize],
                        op::LEN => len,
                        op::MSH => match load(i.k, op::B) {
                            Some(v) => (v & 0x0f) * 4,
                            None => return 0,
                        },
                        _ => return 0,
                    };
                }
                op::ST => mem[(i.k & 15) as usize] = a,
                op::STX => mem[(i.k & 15) as usize] = x,
                op::ALU => {
                    a = match i.code & 0xf0 {
                        op::ADD => a.wrapping_add(src),
                        op::SUB => a.wrapping_sub(src),
                        op::MUL => a.wrapping_mul(src),
                        op::DIV => match a.checked_div(src) {
                            Some(v) => v,
                            None => return 0,
                        },
                        op::MOD => match a.checked_rem(src) {
                            Some(v) => v,
                            None => return 0,
                        },
                        op::OR => a | src,
                        op::AND => a & src,
                        op::XOR => a ^ src,
                        // The kernel uses the low five bits of a shift.
                        op::LSH => a.wrapping_shl(src),
                        op::RSH => a.wrapping_shr(src),
                        op::NEG => a.wrapping_neg(),
                        _ => return 0,
                    };
                }
                op::JMP => {
                    let taken = match i.code & 0xf0 {
                        op::JA => {
                            let Some(to) = pc.checked_add(i.k as usize) else { return 0 };
                            pc = to;
                            continue;
                        }
                        op::JEQ => a == src,
                        op::JGT => a > src,
                        op::JGE => a >= src,
                        op::JSET => a & src != 0,
                        _ => return 0,
                    };
                    pc += usize::from(if taken { i.jt } else { i.jf });
                }
                op::RET => {
                    return if i.code & 0x18 == op::A { a } else { i.k };
                }
                op::MISC => {
                    if i.code & 0xf8 == op::TXA {
                        a = x;
                    } else {
                        x = a;
                    }
                }
                _ => return 0,
            }
        }
        0
    }
}

/// One instruction, with `after` instructions behind it, as Linux's `bpf_check_classic` checks it.
fn check(i: Insn, after: usize) -> Result<(), String> {
    let (class, size, mode) = (i.code & 0x07, i.code & 0x18, i.code & 0xe0);
    let (operation, source) = (i.code & 0xf0, i.code & 0x08);
    let known = i.code <= 0xff
        && match class {
            op::LD => match mode {
                op::ABS | op::IND => size != 0x18,
                op::IMM | op::MEM | op::LEN => size == op::W,
                _ => false,
            },
            op::LDX => match mode {
                op::IMM | op::MEM | op::LEN => size == op::W,
                op::MSH => size == op::B,
                _ => false,
            },
            op::ST | op::STX => i.code == class,
            op::ALU => operation <= op::XOR && (operation != op::NEG || source == op::K),
            op::JMP => operation <= op::JSET && (operation != op::JA || source == op::K),
            op::RET => matches!(i.code ^ class, op::K | op::A),
            _ => matches!(i.code ^ class, op::TAX | op::TXA),
        };
    if !known {
        return Err(format!("has the unknown code {:#04x}", i.code));
    }
    match class {
        op::ALU if source == op::K => match operation {
            op::DIV | op::MOD if i.k == 0 => return Err(String::from("divides by zero")),
            op::LSH | op::RSH if i.k >= 32 => return Err(format!("shifts by {}", i.k)),
            _ => {}
        },
        op::JMP => {
            let farthest = if operation == op::JA { i.k as usize } else { usize::from(i.jt.max(i.jf)) };
            if farthest >= after {
                return Err(String::from("jumps past the end"));
            }
        }
        op::ST | op::STX if i.k >= 16 => return Err(format!("uses scratch memory slot {}", i.k)),
        op::LD | op::LDX if mode == op::MEM && i.k >= 16 => {
            return Err(format!("uses scratch memory slot {}", i.k));
        }
        // `SKF_AD_OFF` and the words from `SKF_AD_PROTOCOL` to `SKF_AD_VLAN_TPID`.
        op::LD if mode == op::ABS && i.k >= 0xffff_f000 => {
            let word = i.k - 0xffff_f000;
            if word > 60 || word % 4 != 0 {
                return Err(format!("loads at the unknown ancillary offset {word}"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// The first instruction that reads a scratch slot not written on every path to it: Linux's
/// `check_load_and_stores`. Jumps only go forward and were checked, so one pass is enough.
fn unwritten_read(insns: &[Insn]) -> Option<usize> {
    // One bit per slot written; what jumps to each instruction had written.
    let mut arriving = vec![u16::MAX; insns.len()];
    let mut written = 0u16;
    for (pc, i) in insns.iter().enumerate() {
        written &= arriving[pc];
        match i.code & 0x07 {
            op::ST | op::STX => written |= 1 << i.k,
            op::LD | op::LDX if i.code & 0xe0 == op::MEM && written & (1 << i.k) == 0 => return Some(pc),
            op::JMP => {
                if i.code & 0xf0 == op::JA {
                    arriving[pc + 1 + i.k as usize] &= written;
                } else {
                    arriving[pc + 1 + usize::from(i.jt)] &= written;
                    arriving[pc + 1 + usize::from(i.jf)] &= written;
                }
                written = u16::MAX;
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(types: &[u16]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        for t in types {
            f.extend_from_slice(&t.to_be_bytes());
            f.extend_from_slice(&[0, 5]); // a TCI, or payload after the final type
        }
        f.resize(64, 0xab);
        f
    }

    #[test]
    fn an_ethertype_filter_accepts_its_types_tagged_untagged_and_double_tagged() {
        let p = Program::ethertypes([0x88ccu16, 0x88f7]).expect("program");
        for accepted in
            [&[0x88cc][..], &[0x88f7], &[0x8100, 0x88cc], &[0x88a8, 0x88f7], &[0x88a8, 0x8100, 0x88cc]]
        {
            assert_eq!(p.run(&frame(accepted)), ACCEPT, "{accepted:x?}");
        }
        for rejected in
            [&[0x0800][..], &[0x8100, 0x0800], &[0x88a8, 0x8100, 0x86dd], &[0x8100, 0x8100, 0x8100, 0x88cc]]
        {
            assert_eq!(p.run(&frame(rejected)), 0, "{rejected:x?}");
        }
    }

    #[test]
    fn a_frame_too_short_to_hold_a_type_is_rejected() {
        let p = Program::ethertypes([0x88ccu16]).expect("program");
        assert_eq!(p.run(&[0u8; 13]), 0);
        assert_eq!(p.run(&[]), 0);
    }

    /// Threat model T-04: a jump as far as `u32::MAX` is refused, never wrapped.
    #[test]
    fn a_far_jump_is_refused_on_every_pointer_width() {
        let far = vec![Insn::new(op::JMP | op::JA, 0, 0, u32::MAX), Insn::new(op::RET | op::K, 0, 0, 1)];
        assert!(Program::new(far).is_err());
    }

    /// Threat model T-04.
    #[test]
    fn the_builder_refuses_what_the_kernel_would() {
        assert!(Program::ethertypes::<u16>([]).is_err());
        assert!(Program::ethertypes([1u16; 65]).is_err());
        assert!(Program::ethertypes([1u16; 64]).is_ok());
        assert!(Program::new(vec![]).is_err());
        assert!(
            Program::new(vec![Insn::new(op::JMP | op::JEQ, 5, 0, 0), Insn::new(op::RET, 0, 0, 0)]).is_err()
        );
        assert!(Program::new(vec![Insn::new(op::LD | op::IMM, 0, 0, 1)]).is_err(), "no return");
        assert!(Program::new(vec![Insn::new(op::ST, 0, 0, 16), Insn::new(op::RET, 0, 0, 0)]).is_err());
    }

    /// Threat model T-04: what the kernel's checker refuses, each naming the instruction. The same
    /// kinds of program are put to a real kernel in `tests/bpf_kernel.rs`.
    #[test]
    fn programs_the_kernel_refuses_are_refused_naming_the_instruction() {
        let ret = Insn::new(op::RET | op::K, 0, 0, 1);
        for (bad, why) in [
            (Insn::new(op::ALU | op::DIV | op::K, 0, 0, 0), "divides by zero"),
            (Insn::new(op::ALU | op::MOD | op::K, 0, 0, 0), "divides by zero"),
            (Insn::new(op::ALU | op::LSH | op::K, 0, 0, 32), "shifts by 32"),
            (Insn::new(op::LD | op::MEM, 0, 0, 0), "before it is written"),
            (Insn::new(op::LDX | op::MEM, 0, 0, 16), "slot 16"),
            (Insn::new(op::RET | op::X, 0, 0, 0), "unknown code"),
            (Insn::new(0x00ff, 0, 0, 0), "unknown code"),
            (Insn::new(op::LDX | op::ABS, 0, 0, 0), "unknown code"),
            (Insn::new(op::LD | op::W | op::ABS, 0, 0, 0xffff_f040), "ancillary offset 64"),
        ] {
            let e = Program::new(vec![ret, bad, ret]).expect_err(why).to_string();
            assert!(e.contains("instruction 1") && e.contains(why), "{e}");
        }
        // A slot written on one path only is not written.
        let one_path = vec![
            Insn::new(op::LD | op::LEN, 0, 0, 0),
            Insn::new(op::JMP | op::JGT | op::K, 0, 1, 60),
            Insn::new(op::ST, 0, 0, 2),
            Insn::new(op::LD | op::MEM, 0, 0, 2),
            Insn::new(op::RET | op::A, 0, 0, 0),
        ];
        let e = Program::new(one_path).expect_err("unwritten on the other path").to_string();
        assert!(e.contains("instruction 3"), "{e}");
    }

    #[test]
    fn the_largest_ethertype_filter_accepts_each_of_its_types() {
        let types: Vec<u16> = (0x9000..0x9040).collect();
        let p = Program::ethertypes(types.iter().copied()).expect("64 types");
        for t in types {
            for path in [&[t][..], &[0x8100, t], &[0x88a8, 0x8100, t]] {
                assert_eq!(p.run(&frame(path)), ACCEPT, "{path:x?}");
            }
        }
        for path in [&[0x9040][..], &[0x8100, 0x9040], &[0x88a8, 0x8100, 0x9040]] {
            assert_eq!(p.run(&frame(path)), 0, "{path:x?}");
        }
    }

    #[test]
    fn a_custom_program_runs_as_written() {
        // Accept frames whose source MAC (offset 6) starts 02:00:00:00 — "from one vendor".
        let p = Program::new(vec![
            Insn::new(op::LD | op::W | op::ABS, 0, 0, 6),
            Insn::new(op::JMP | op::JEQ | op::K, 0, 1, 0x0200_0000),
            Insn::new(op::RET | op::K, 0, 0, ACCEPT),
            Insn::new(op::RET | op::K, 0, 0, 0),
        ])
        .expect("program");
        let mut f = vec![0u8; 60];
        f[6] = 2;
        assert_eq!(p.run(&f), ACCEPT);
        f[6] = 4;
        assert_eq!(p.run(&f), 0);
    }

    #[test]
    fn arithmetic_and_scratch_memory_behave_like_the_kernel() {
        let p = Program::new(vec![
            Insn::new(op::LD | op::LEN, 0, 0, 0),
            Insn::new(op::ST, 0, 0, 3),
            Insn::new(op::LDX | op::MEM, 0, 0, 3),
            Insn::new(op::ALU | op::DIV | op::X, 0, 0, 0), // 10 / 10
            Insn::new(op::ALU | op::LSH | op::X, 0, 0, 0), // 1 << 10
            Insn::new(op::RET | op::A, 0, 0, 0),
        ])
        .expect("program");
        assert_eq!(p.run(&[0; 10]), 1 << 10);
        assert_eq!(p.run(&[0; 33]), 2, "a shift by 33 is a shift by 1");
        assert_eq!(p.run(&[]), 0, "a division by zero ends with 0");
        let q = Program::new(vec![
            Insn::new(op::LD | op::LEN, 0, 0, 0),
            Insn::new(op::ALU | op::MUL | op::K, 0, 0, 3),
            Insn::new(op::MISC | op::TAX, 0, 0, 0),
            Insn::new(op::MISC | op::TXA, 0, 0, 0),
            Insn::new(op::RET | op::A, 0, 0, 0),
        ])
        .expect("program");
        assert_eq!(q.run(&[0; 10]), 30);
    }
}
