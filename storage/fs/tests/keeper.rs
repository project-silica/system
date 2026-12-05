//! A volume whose key is kept apart from the engine: the filesystem
//! service's, whose key holder (`fskey`) is another process. The engine
//! reaches the key only through `Keeper`; here the keeper works on its
//! own copy of what it is handed, as the key holder works on a page it
//! was lent, and the engine never sees the volume key.

use std::cell::RefCell;
use std::rc::Rc;

use silica_fs::{Access, BLOCK, Config, Disk, Error, Fs, Keeper, Kind, Local, Ptr, ROOT, SLOTS, Slot};

#[derive(Clone)]
struct Ram(Rc<RefCell<Vec<u8>>>);

impl Disk for Ram {
    fn blocks(&self) -> u64 {
        (self.0.borrow().len() / BLOCK) as u64
    }
    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        out.copy_from_slice(&self.0.borrow()[block as usize * BLOCK..][..BLOCK]);
        Ok(())
    }
    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error> {
        self.0.borrow_mut()[block as usize * BLOCK..][..BLOCK].copy_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

const MACHINE: [u8; 32] = [7; 32];

/// The key holder: the volume key, opened with the machine's key, and a
/// page of its own it copies what it is handed into and back from.
struct Apart {
    local: Local,
    page: Vec<u8>,
    calls: Rc<RefCell<u64>>,
}

impl Apart {
    fn new(local: Local, calls: &Rc<RefCell<u64>>) -> Apart {
        Apart { local, page: vec![0; BLOCK], calls: calls.clone() }
    }

    fn lend(&mut self, ad: &[u8], text: &[u8]) -> usize {
        *self.calls.borrow_mut() += 1;
        self.page[..ad.len()].copy_from_slice(ad);
        self.page[ad.len()..ad.len() + text.len()].copy_from_slice(text);
        ad.len() + text.len()
    }
}

impl Keeper for Apart {
    fn unlock(&mut self, uuid: &[u8; 16], slots: &[Slot; SLOTS]) -> Result<bool, Error> {
        self.local.unlock(uuid, slots)
    }
    fn seal(&mut self, addr: u64, txg: u64, ad: &[u8], text: &mut [u8]) -> Result<[u8; 16], Error> {
        let end = self.lend(ad, text);
        let (head, body) = self.page[..end].split_at_mut(ad.len());
        let tag = self.local.seal(addr, txg, head, body)?;
        text.copy_from_slice(body);
        Ok(tag)
    }
    fn open(&mut self, ptr: &Ptr, ad: &[u8], text: &mut [u8]) -> Result<(), Error> {
        let end = self.lend(ad, text);
        let (head, body) = self.page[..end].split_at_mut(ad.len());
        self.local.open(ptr, head, body)?;
        text.copy_from_slice(body);
        Ok(())
    }
    fn names(&mut self) -> Result<[u8; 32], Error> {
        self.local.names()
    }
}

fn small() -> Config {
    // Few pages and nodes kept: most of what is read comes from the disk.
    Config { nodes: 8, pages: 4, dirty_pages: 2, dirty_nodes: 16 }
}

fn bytes(seed: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[test]
fn a_volume_whose_key_is_kept_apart_reads_back_from_its_disk() {
    let ram = Ram(Rc::new(RefCell::new(vec![0; 2048 * BLOCK])));
    let calls = Rc::new(RefCell::new(0));
    let uuid = [3; 16];
    let mut local = Local::with_key(&[9; 32], &Access::Clear);
    let slot = local.slot(&uuid, &Access::Kek(&MACHINE, [1; 12])).unwrap();
    let mut fs = Fs::format_with(ram.clone(), Box::new(Apart::new(local, &calls)), uuid, slot, small()).unwrap();
    let data = bytes(5, 300 * 1024);
    let f = fs.create(ROOT, "big", Kind::File, 1).unwrap();
    fs.write(f, 0, &data, 2).unwrap();
    fs.sync().unwrap();
    let mut back = vec![0; data.len()];
    assert_eq!(fs.read(f, 0, &mut back).unwrap(), data.len());
    assert!(back == data, "read back in the same mount");
    drop(fs);
    assert!(*calls.borrow() > 75, "the blocks were sealed by the keeper ({} calls)", calls.borrow());

    let opened = Local::new(&Access::Kek(&MACHINE, [0; 12]));
    let mut fs = Fs::mount_with(ram.clone(), Box::new(Apart::new(opened, &calls)), small()).unwrap();
    let (f, _) = fs.lookup(ROOT, "big").unwrap();
    let mut back = vec![0; data.len()];
    assert_eq!(fs.read(f, 0, &mut back).unwrap(), data.len());
    assert!(back == data, "read back after mounting again");

    let other = Local::new(&Access::Kek(&[8; 32], [0; 12]));
    assert_eq!(Fs::mount_with(ram, Box::new(Apart::new(other, &calls)), small()).err(), Some(Error::Locked));
}
