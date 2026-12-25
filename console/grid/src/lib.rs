#![no_std]

extern crate alloc;

use alloc::vec::Vec;

pub const CELL: (u32, u32) = (8, 16);
pub const MAX_SIDE: u32 = 16384;
pub const MAX_CELLS: u32 = 65_536;

pub fn grid_size(width: u32, height: u32) -> Option<(u32, u32)> {
    let (columns, rows) = (width / CELL.0, height / CELL.1);
    let cells = u64::from(columns) * u64::from(rows);
    (columns > 0 && rows > 0 && width <= MAX_SIDE && height <= MAX_SIDE && cells <= u64::from(MAX_CELLS)).then_some((columns, rows))
}

fn alloc_cells(columns: u32, rows: u32) -> Option<Vec<char>> {
    let n = usize::try_from(u64::from(columns).checked_mul(u64::from(rows))?).ok()?;
    if n == 0 || n > MAX_CELLS as usize {
        return None;
    }
    let mut cells = Vec::new();
    cells.try_reserve_exact(n).ok()?;
    cells.resize(n, ' ');
    Some(cells)
}

pub struct Grid {
    columns: u32,
    rows: u32,
    cells: Vec<char>,
    column: u32,
    row: u32,
}

impl Grid {
    pub fn new(columns: u32, rows: u32) -> Option<Grid> {
        let cells = alloc_cells(columns, rows)?;
        Some(Grid { columns, rows, cells, column: 0, row: 0 })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.columns, self.rows)
    }

    pub fn cells(&self) -> &[char] {
        &self.cells
    }

    pub fn resize(&mut self, columns: u32, rows: u32) -> bool {
        let Some(mut cells) = alloc_cells(columns, rows) else { return false };
        let (oc, nc) = (self.columns as usize, columns as usize);
        let kept = (self.row + 1).min(rows);
        let first = self.row + 1 - kept;
        for r in 0..kept as usize {
            let from = &self.cells[(first as usize + r) * oc..][..oc.min(nc)];
            cells[r * nc..r * nc + from.len()].copy_from_slice(from);
        }
        self.cells = cells;
        (self.columns, self.rows) = (columns, rows);
        self.row = kept - 1;
        self.column = self.column.min(columns);
        true
    }

    fn newline(&mut self) {
        self.column = 0;
        if self.row + 1 < self.rows {
            self.row += 1;
            return;
        }
        let c = self.columns as usize;
        self.cells.copy_within(c.., 0);
        let n = self.cells.len();
        self.cells[n - c..].fill(' ');
    }

    pub fn write(&mut self, text: &str) {
        for ch in text.chars() {
            match ch {
                '\n' => self.newline(),
                '\r' => self.column = 0,
                ch => {
                    if self.column == self.columns {
                        self.newline();
                    }
                    self.cells[(self.row * self.columns + self.column) as usize] = ch;
                    self.column += 1;
                }
            }
        }
    }

    pub fn backspace(&mut self) {
        if self.column > 0 {
            self.column -= 1;
            self.cells[(self.row * self.columns + self.column) as usize] = ' ';
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::string::String;

    fn row(g: &Grid, r: usize) -> String {
        let c = g.size().0 as usize;
        g.cells()[r * c..r * c + c].iter().collect::<String>().trim_end().into()
    }

    #[test]
    fn a_display_mode_sizes_the_grid_only_within_bounds() {
        assert_eq!(grid_size(1024, 768), Some((128, 48)));
        assert_eq!(grid_size(3840, 2160), Some((480, 135)));
        assert_eq!(grid_size(MAX_SIDE, 512), Some((2048, 32)));
        assert_eq!(grid_size(MAX_SIDE, 528), None);
        assert_eq!(grid_size(MAX_SIDE, MAX_SIDE), None);
        assert!(Grid::new(2048, 1024).is_none());
        assert_eq!(grid_size(7, 768), None);
        assert_eq!(grid_size(1024, 15), None);
        assert_eq!(grid_size(MAX_SIDE + 8, 768), None);
        assert_eq!(grid_size(1 << 31, 1 << 31), None);
        assert_eq!(grid_size(u32::MAX, u32::MAX), None);
    }

    #[test]
    fn the_grid_follows_a_display_of_another_size() {
        let mut g = Grid::new(10, 4).unwrap();
        g.write("one\ntwo\nthree\nfour\nfive");
        assert_eq!((row(&g, 0), row(&g, 3)), ("two".into(), "five".into()));
        assert!(g.resize(4, 2));
        assert_eq!((g.size(), row(&g, 0), row(&g, 1)), ((4, 2), "four".into(), "five".into()));
        assert_eq!(g.cells().len(), 8);
        g.write("!");
        assert_eq!((row(&g, 0), row(&g, 1)), ("five".into(), "!".into()));
        g.backspace();
        g.write("six");
        assert_eq!((row(&g, 0), row(&g, 1)), ("five".into(), "six".into()));
        assert!(g.resize(20, 6));
        assert_eq!((row(&g, 0), row(&g, 1), row(&g, 2)), ("five".into(), "six".into(), "".into()));
        g.write("teen");
        assert_eq!(row(&g, 1), "sixteen");
        assert!(!g.resize(2048, 1024));
        assert_eq!((g.size(), row(&g, 1)), ((20, 6), "sixteen".into()));
    }
}
