//! Restricted FAT32 mapper for a dedicated, exclusively mounted boot card.
//! Files and metadata are never created, resized or repaired by the firmware.
//! Layout: https://www.cs.fsu.edu/~cop4610t/assignments/project3/spec/fatspec.pdf
#[cfg(test)]
mod tests;

#[allow(clippy::result_unit_err)]
pub trait Disk {
    fn read(&mut self, lba: u32, sector: &mut [u8; 512]) -> Result<(), ()>;
    fn write(&mut self, lba: u32, sector: &[u8; 512]) -> Result<(), ()>;
    fn sectors(&self) -> u64;
}

impl<D: Disk> Disk for &mut D {
    fn read(&mut self, lba: u32, sector: &mut [u8; 512]) -> Result<(), ()> {
        (**self).read(lba, sector)
    }
    fn write(&mut self, lba: u32, sector: &[u8; 512]) -> Result<(), ()> {
        (**self).write(lba, sector)
    }
    fn sectors(&self) -> u64 {
        (**self).sectors()
    }
}

const FILE: &[u8; 11] = b"FIDO2KEYBIN";
const BLOCKS: usize = 64;
type Check<T> = Result<T, &'static str>;

/// The only writable sectors are the 32 KiB of FIDO2KEY.BIN. Even a final
/// cluster larger than the file does not expose any of its slack space.
pub struct Volume<D: Disk> {
    disk: D,
    blocks: [u32; BLOCKS],
}

impl<D: Disk> Volume<D> {
    pub fn open(mut disk: D) -> Check<Self> {
        let mut fat = Fat::mount(&mut disk)?;
        let mut first = None;
        let root = fat.root;
        fat.directory(root, |_, entry, start| {
            if entry[..11].eq_ignore_ascii_case(FILE)
                && (entry[11] & !0x20 != 0
                    || word(entry, 28) != (BLOCKS * 512) as u32
                    || first.replace(start).is_some())
            {
                return Err("Invalid key file");
            }
            Ok(())
        })?;

        let mut cluster = first.ok_or("No key file")?;
        let mut blocks = [0u32; BLOCKS];
        for (i, chunk) in blocks.chunks_mut(fat.spc as usize).enumerate() {
            if i != 0 {
                cluster = fat.next(cluster)?.ok_or("Short key file")?;
            }
            let lba = fat.lba(cluster)?;
            for (offset, block) in chunk.iter_mut().enumerate() {
                *block = lba + offset as u32;
            }
        }
        if fat.next(cluster)?.is_some() {
            return Err("Long or cyclic key file");
        }
        fat.check_ownership(cluster)?;
        Ok(Self { disk, blocks })
    }
}

impl<D: Disk> Disk for Volume<D> {
    fn read(&mut self, index: u32, sector: &mut [u8; 512]) -> Result<(), ()> {
        let &lba = self.blocks.get(index as usize).ok_or(())?;
        self.disk.read(lba, sector)
    }

    fn write(&mut self, index: u32, sector: &[u8; 512]) -> Result<(), ()> {
        let &lba = self.blocks.get(index as usize).ok_or(())?;
        self.disk.write(lba, sector)
    }

    fn sectors(&self) -> u64 {
        BLOCKS as u64
    }
}

fn short(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(buf[offset..offset + 2].try_into().unwrap())
}
fn word(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn boot<D: Disk>(disk: &mut D, lba: u32) -> Check<[u8; 512]> {
    let mut sector = [0; 512];
    disk.read(lba, &mut sector).map_err(|_| "SD boot read")?;
    if sector[510..] != [0x55, 0xaa] {
        return Err("SD boot signature");
    }
    Ok(sector)
}

/// Accept one FAT32 primary partition or FAT32 directly at LBA 0.
fn partition(sector: &[u8; 512], size: u64) -> Check<(u32, u64)> {
    let size = size.min(1 << 32);
    let bpb = short(sector, 11) == 512
        && sector[13].is_power_of_two()
        && matches!(sector[16], 1 | 2)
        && short(sector, 22) == 0;
    let mut parts = [(0u64, 0u64); 4];
    let mut fat = None;
    for (i, p) in sector[446..510].as_chunks::<16>().0.iter().enumerate() {
        if p[4] == 0 {
            continue;
        }
        let start = word(p, 8);
        let count = word(p, 12);
        let end = u64::from(start) + u64::from(count);
        let valid = matches!(p[0], 0 | 0x80) && start > 0 && count > 0 && end <= size;
        if bpb {
            // A superfloppy has boot code in place of partition entries.
            if valid && matches!(p[4], 0x0b | 0x0c | 0xee) {
                return Err("Ambiguous SD format");
            }
            continue;
        }
        if !valid
            || p[4] == 0xee
            || parts[..i]
                .iter()
                .any(|&(a, b)| a < end && u64::from(start) < b)
        {
            return Err("Invalid MBR");
        }
        parts[i] = (u64::from(start), end);
        if matches!(p[4], 0x0b | 0x0c) && fat.replace((start, u64::from(count))).is_some() {
            return Err("Multiple FAT32 partitions");
        }
    }
    if bpb {
        Ok((0, size))
    } else {
        fat.ok_or("No FAT32 partition")
    }
}

struct Fat<'a, D> {
    disk: &'a mut D,
    root: u32,
    spc: u32,
    max: u32,
    table: u32,
    mirror: u32,
    data: u32,
    cached: Option<u32>,
    entries: [u8; 512],
    copy: [u8; 512],
    links_left: u32,
    reads_left: u32,
}

impl<'a, D: Disk> Fat<'a, D> {
    fn mount(disk: &'a mut D) -> Check<Self> {
        let mut b = boot(disk, 0)?;
        let (start, available) = partition(&b, disk.sectors())?;
        if start != 0 {
            b = boot(disk, start)?;
        }
        let spc = u32::from(b[13]);
        let reserved = short(&b, 14);
        let copies = u32::from(b[16]);
        let total = word(&b, 32);
        let fatsz = word(&b, 36);
        // Support standard mirrored FAT32 only. Check geometry in u64 so
        // neither malformed sizes nor the last sector of a 2 TiB card wrap.
        let overhead = u64::from(reserved) + u64::from(copies) * u64::from(fatsz);
        if short(&b, 11) != 512
            || !spc.is_power_of_two()
            || reserved == 0
            || !matches!(copies, 1 | 2)
            || short(&b, 17) != 0
            || short(&b, 19) != 0
            || short(&b, 22) != 0
            || short(&b, 40) & 0x80 != 0
            || short(&b, 42) != 0
            || [short(&b, 48), short(&b, 50)]
                .iter()
                .any(|&s| s != 0xffff && s >= reserved)
            || available < u64::from(total)
            || overhead >= u64::from(total)
        {
            return Err("Invalid FAT32 geometry");
        }
        let clusters = (total - overhead as u32) / spc;
        if !(65525..=0x0fff_ffee).contains(&clusters) || (clusters + 2).div_ceil(128) > fatsz {
            return Err("Invalid FAT32 size");
        }
        Ok(Self {
            disk,
            root: word(&b, 44),
            spc,
            max: clusters + 1,
            table: start + u32::from(reserved),
            mirror: if copies == 2 { fatsz } else { 0 },
            data: start + overhead as u32,
            cached: None,
            entries: [0; 512],
            copy: [0; 512],
            // Bound work on corrupt loops and heavily fragmented cards.
            links_left: 131072,
            reads_left: 4096,
        })
    }

    fn lba(&self, cluster: u32) -> Check<u32> {
        if !(2..=self.max).contains(&cluster) {
            return Err("Invalid FAT cluster");
        }
        Ok(self.data + (cluster - 2) * self.spc)
    }

    fn next(&mut self, cluster: u32) -> Check<Option<u32>> {
        self.lba(cluster)?;
        self.links_left = self.links_left.checked_sub(1).ok_or("FAT chain limit")?;
        let lba = self.table + cluster / 128;
        if self.cached != Some(lba) {
            self.reads_left = self.reads_left.checked_sub(1).ok_or("FAT read limit")?;
            self.disk
                .read(lba, &mut self.entries)
                .map_err(|_| "FAT read")?;
            if self.mirror != 0 {
                self.disk
                    .read(lba + self.mirror, &mut self.copy)
                    .map_err(|_| "FAT mirror read")?;
            }
            self.cached = Some(lba);
        }
        let offset = (cluster % 128 * 4) as usize;
        let value = word(&self.entries, offset) & 0x0fff_ffff;
        if self.mirror != 0 && word(&self.copy, offset) & 0x0fff_ffff != value {
            return Err("FAT mirror mismatch");
        }
        if value >= 0x0fff_fff8 {
            return Ok(None);
        }
        self.lba(value)?;
        Ok(Some(value))
    }

    fn directory(
        &mut self,
        mut cluster: u32,
        mut visit: impl FnMut(&mut Self, &[u8], u32) -> Check<()>,
    ) -> Check<u32> {
        let mut done = false;
        let mut sector = [0; 512];
        loop {
            let base = self.lba(cluster)?;
            for i in 0..self.spc {
                if done {
                    break;
                }
                self.reads_left = self
                    .reads_left
                    .checked_sub(1)
                    .ok_or("Directory read limit")?;
                self.disk
                    .read(base + i, &mut sector)
                    .map_err(|_| "Directory read")?;
                for entry in sector.as_chunks::<32>().0 {
                    if entry[0] == 0 {
                        done = true;
                        break;
                    }
                    if entry[0] == 0xe5 || entry[11] & 0x08 != 0 {
                        continue; // deleted, volume label, or long-name component
                    }
                    let first = u32::from(short(entry, 20)) << 16 | u32::from(short(entry, 26));
                    visit(self, entry, first)?;
                }
            }
            let Some(next) = self.next(cluster)? else {
                return Ok(cluster);
            };
            cluster = next;
        }
    }

    // In a static FAT, any two intersecting chains have the same final
    // cluster. Check all reachable files and directories, including boot
    // images, without reading their contents or allocating a card-size map.
    fn check_ownership(&mut self, tail: u32) -> Check<()> {
        let mut dirs = [0u32; 128];
        dirs[0] = self.root;
        let mut count = 1;
        let mut i = 0;
        while i < count {
            let end = self.directory(dirs[i], |fat, entry, mut first| {
                if i == 0 && entry[..11].eq_ignore_ascii_case(FILE) {
                    return Ok(());
                }
                if entry[11] & 0x10 != 0 {
                    if &entry[..11] == b".          " || &entry[..11] == b"..         " {
                        return Ok(());
                    }
                    if count == dirs.len() || dirs[..count].contains(&first) {
                        return Err("Directory limit or loop");
                    }
                    dirs[count] = first;
                    count += 1;
                } else if first != 0 || word(entry, 28) != 0 {
                    while let Some(next) = fat.next(first)? {
                        first = next;
                    }
                    if first == tail {
                        return Err("Key file crosslink");
                    }
                }
                Ok(())
            })?;
            if end == tail {
                return Err("Key directory crosslink");
            }
            i += 1;
        }
        Ok(())
    }
}
