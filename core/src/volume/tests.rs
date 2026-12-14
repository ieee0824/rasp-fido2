use super::*;
use std::collections::BTreeMap;

const FAT: u32 = 1024;
const RESERVED: u32 = 32;
const CLUSTERS: u32 = 100_000;
const EOC: u32 = 0x0fff_ffff;
const PART: u32 = 2048;

#[derive(Clone)]
struct Card {
    start: u32,
    spc: u32,
    blocks: BTreeMap<u32, [u8; 512]>,
    writes: usize,
}

impl Disk for Card {
    fn read(&mut self, lba: u32, sector: &mut [u8; 512]) -> Result<(), ()> {
        assert!(u64::from(lba) < self.sectors());
        *sector = self.blocks.get(&lba).copied().unwrap_or([0; 512]);
        Ok(())
    }
    fn write(&mut self, lba: u32, sector: &[u8; 512]) -> Result<(), ()> {
        assert!(u64::from(lba) < self.sectors());
        self.writes += 1;
        self.blocks.insert(lba, *sector);
        Ok(())
    }
    fn sectors(&self) -> u64 {
        u64::from(self.lba(CLUSTERS + 2))
    }
}

fn put(buf: &mut [u8], pos: usize, n: u32) {
    buf[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
}

impl Card {
    fn block(&mut self, lba: u32) -> &mut [u8; 512] {
        self.blocks.entry(lba).or_insert([0; 512])
    }
    fn lba(&self, cluster: u32) -> u32 {
        self.start + RESERVED + 2 * FAT + (cluster - 2) * self.spc
    }
    fn link(&mut self, cluster: u32, next: u32) {
        for offset in [0, FAT] {
            let sector = self.block(self.start + RESERVED + offset + cluster / 128);
            put(sector, (cluster % 128 * 4) as usize, next);
        }
    }
    fn entry(&mut self, dir: u32, index: usize, name: &[u8; 11], attr: u8, first: u32, len: u32) {
        let entry = &mut self.block(self.lba(dir))[index * 32..][..32];
        entry[..11].copy_from_slice(name);
        entry[11] = attr;
        entry[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        entry[26..28].copy_from_slice(&(first as u16).to_le_bytes());
        put(entry, 28, len);
    }
    fn new(start: u32, spc: u32) -> Self {
        let mut card = Self {
            start,
            spc,
            blocks: BTreeMap::new(),
            writes: 0,
        };
        let count = card.sectors() as u32 - start;
        if start > 0 {
            let mbr = card.block(0);
            mbr[510..].copy_from_slice(&[0x55, 0xaa]);
            mbr[450] = 0x0c;
            put(mbr, 454, start);
            put(mbr, 458, count);
        }
        let bpb = card.block(start);
        bpb[510..].copy_from_slice(&[0x55, 0xaa]);
        bpb[12] = 2;
        bpb[13] = spc as u8;
        bpb[14] = RESERVED as u8;
        bpb[16] = 2;
        put(bpb, 32, count);
        put(bpb, 36, FAT);
        put(bpb, 44, 2);
        card.link(2, EOC);
        card.link(3, 4);
        card.link(4, EOC);
        card.entry(2, 0, b"KERNEL  IMG", 0x20, 3, spc * 1024);
        card.entry(2, 1, FILE, 0x20, 70_000, 32768);
        let n = 64u32.div_ceil(spc);
        for i in 0..n {
            let c = 70_000 + 3 * i;
            card.link(c, if i + 1 == n { EOC } else { c + 3 });
        }
        card
    }
}

#[test]
fn maps_only_file_sectors_including_fragmentation_and_slack() {
    for (start, spc) in [(0, 1), (PART, 8), (PART, 64), (0, 128)] {
        let card = Card::new(start, spc);
        let mut expected = card.clone();
        let mut vol = Volume::open(card).unwrap();
        assert_eq!(vol.sectors(), 64);
        for n in 0..64 {
            let data = [1 + n as u8; 512];
            let lba = expected.lba(70_000 + 3 * (n / spc)) + n % spc;
            expected.write(lba, &data).unwrap();
            vol.write(n, &data).unwrap();
            let mut read = [0; 512];
            vol.read(n, &mut read).unwrap();
            assert_eq!(read, data);
        }
        for index in [64, u32::MAX] {
            assert!(vol.write(index, &[7; 512]).is_err());
            assert!(vol.read(index, &mut [0; 512]).is_err());
        }
        assert_eq!(vol.disk.writes, 64);
        assert!(vol.disk.blocks == expected.blocks);
    }
}

#[test]
fn rejects_invalid_geometry_before_writes() {
    let base = Card::new(PART, 8);
    for (lba, offset, value) in [
        (0, 454, u32::MAX),
        (0, 458, u32::MAX),
        (PART, 11, 0),
        (PART, 13, 3),
        (PART, 32, u32::MAX),
        (PART, 36, 1),
        (PART, 36, u32::MAX),
        (PART, 40, 0x80),
        (PART, 44, 1),
        (PART, 44, CLUSTERS + 2),
        (PART, 48, RESERVED),
    ] {
        let mut card = base.clone();
        put(card.block(lba), offset, value);
        assert!(Volume::open(card).is_err());
    }
    for kind in [0x83, 0x0b] {
        let mut card = base.clone();
        let mbr = card.block(0);
        mbr[466] = kind;
        put(mbr, 470, if kind == 0x83 { PART + 5 } else { 1 });
        put(mbr, 474, 100);
        assert!(Volume::open(card).is_err());
    }
}

#[test]
fn rejects_missing_duplicate_malformed_and_crosslinked_files() {
    let base = Card::new(PART, 32);
    for (attr, size) in [(1, 32768), (0x10, 32768), (0x20, 0), (0x20, 32769)] {
        let mut card = base.clone();
        card.entry(2, 1, FILE, attr, 70_000, size);
        assert!(Volume::open(card).is_err());
    }
    let mut card = base.clone();
    card.block(card.lba(2))[32] = 0xe5;
    assert!(Volume::open(card).is_err());
    let mut card = base.clone();
    card.entry(2, 2, FILE, 0x20, 70_000, 32768);
    assert!(Volume::open(card).is_err());
    for (from, to) in [
        (70_000, 0),
        (70_000, 1),
        (70_000, CLUSTERS + 2),
        (70_000, 0x0fff_fff7),
        (70_000, EOC),
        (70_003, 70_000),
        (70_003, 3),
        (70_000, 2),
        (3, 70_003),
        (2, 70_000),
    ] {
        let mut card = base.clone();
        card.link(from, to);
        assert!(Volume::open(card).is_err());
    }
    let mut card = base.clone();
    put(card.block(PART + RESERVED + FAT), 8, 3);
    assert!(Volume::open(card).is_err());
    let mut card = base;
    card.entry(2, 2, b"SUBDIR     ", 0x10, 9, 0);
    card.link(9, EOC);
    card.entry(9, 0, b".          ", 0x10, 9, 0);
    card.entry(9, 1, b"..         ", 0x10, 0, 0);
    assert!(Volume::open(card.clone()).is_ok());
    card.entry(9, 2, b"OTHER   DAT", 0, 70_003, 512);
    assert!(Volume::open(card).is_err());
}

#[test]
fn follows_multicluster_root_and_rejects_a_loop_after_directory_end() {
    let mut card = Card::new(PART, 1);
    let lba = card.lba(2);
    card.block(lba).fill(0xe5);
    card.block(lba)[0..11].copy_from_slice(FILE);
    card.block(lba)[11] = 0x0f; // LFN components do not allocate a file.
    card.link(2, 4100);
    card.link(4100, EOC);
    card.entry(4100, 0, FILE, 0x20, 70_000, 32768);
    assert!(Volume::open(card.clone()).is_ok());
    card.link(4100, 4100);
    assert!(Volume::open(card).is_err());
}
