//! Which of a surface's client-lent pixel buffers the compositor shows.
//!
//! A client lends buffer `0` with `attach` and, optionally, buffer `1` with
//! `attach_back`. `commit` names the buffer holding the new frame; from the
//! moment it returns the compositor reads only that buffer, so the client may
//! draw into the other one without the compositor ever showing a half-drawn
//! frame. Everything the client says is checked here: an index it never lent,
//! a back buffer without a front one, or a buffer that died.

use silica_protocols::ui::surface::Error as SurfaceError;

/// A surface's lent buffers and the index of the one shown.
#[derive(Debug)]
pub struct SurfaceBuffers<B> {
    front: Option<B>,
    back: Option<B>,
    shown: u8,
}

impl<B> Default for SurfaceBuffers<B> {
    fn default() -> Self {
        Self { front: None, back: None, shown: 0 }
    }
}

impl<B> SurfaceBuffers<B> {
    /// Nothing lent yet.
    pub const fn new() -> Self {
        Self { front: None, back: None, shown: 0 }
    }

    /// `attach`: `buffer` becomes buffer `0` and is shown; any back buffer is
    /// dropped (its geometry no longer matches). The previous buffers are
    /// returned so the caller releases their mappings.
    pub fn attach(&mut self, buffer: B) -> (Option<B>, Option<B>) {
        let old = (self.front.replace(buffer), self.back.take());
        self.shown = 0;
        old
    }

    /// `attach_back`: `buffer` becomes buffer `1`, returning the one it
    /// replaces. Refused before any `attach`.
    pub fn attach_back(&mut self, buffer: B) -> Result<Option<B>, SurfaceError> {
        if self.front.is_none() {
            return Err(SurfaceError::NotAttached);
        }
        Ok(self.back.replace(buffer))
    }

    /// Check a `commit` naming `buffer` without changing anything.
    pub fn check_commit(&self, buffer: u32) -> Result<(), SurfaceError> {
        match buffer {
            0 if self.front.is_some() => Ok(()),
            1 if self.back.is_some() => Ok(()),
            0 | 1 => Err(SurfaceError::NotAttached),
            _ => Err(SurfaceError::Outside),
        }
    }

    /// `commit` naming `buffer`: it becomes the one shown.
    pub fn commit(&mut self, buffer: u32) -> Result<(), SurfaceError> {
        self.check_commit(buffer)?;
        self.shown = buffer as u8;
        Ok(())
    }

    /// The buffer to read pixels from.
    pub fn shown(&self) -> Option<&B> {
        if self.shown == 1 { self.back.as_ref() } else { self.front.as_ref() }
    }

    /// Buffer `0`, whose geometry a back buffer shares.
    pub fn front(&self) -> Option<&B> {
        self.front.as_ref()
    }

    /// Index of the buffer shown (`0` or `1`).
    pub const fn shown_index(&self) -> u8 {
        self.shown
    }

    /// Whether a front buffer is lent.
    pub const fn is_attached(&self) -> bool {
        self.front.is_some()
    }

    /// Drop every buffer `alive` rejects (its frame was revoked: the client
    /// let it go, or ended). What is shown is kept whenever it is alive: a
    /// client that lets go of the buffer it draws into (to make room for a
    /// larger size) keeps its window on screen until it attaches the new one.
    /// A dead buffer that was shown leaves nothing shown (the other one may
    /// be half-drawn) until the next attach or commit.
    pub fn drop_dead(&mut self, alive: impl Fn(&B) -> bool) -> bool {
        let front_dead = self.front.as_ref().is_some_and(|b| !alive(b));
        let back_dead = self.back.as_ref().is_some_and(|b| !alive(b));
        if back_dead {
            self.back = None;
        }
        if front_dead {
            self.front = None;
            if self.shown == 1 && self.back.is_some() {
                // The shown back buffer becomes buffer 0, still shown.
                self.front = self.back.take();
            } else {
                self.back = None;
            }
            self.shown = 0;
        }
        front_dead || back_dead
    }

    /// Whether any lent buffer is dead.
    pub fn any_dead(&self, alive: impl Fn(&B) -> bool) -> bool {
        self.front.as_ref().is_some_and(|b| !alive(b)) || self.back.as_ref().is_some_and(|b| !alive(b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_indices_and_orders_are_refused() {
        let mut b = SurfaceBuffers::<u32>::new();
        assert_eq!(b.commit(0), Err(SurfaceError::NotAttached));
        assert_eq!(b.attach_back(7), Err(SurfaceError::NotAttached));
        b.attach(10);
        assert_eq!(b.commit(1), Err(SurfaceError::NotAttached), "no back buffer lent");
        assert_eq!(b.commit(2), Err(SurfaceError::Outside));
        assert_eq!(b.commit(u32::MAX), Err(SurfaceError::Outside));
        assert_eq!(b.shown(), Some(&10));
    }

    #[test]
    fn attach_drops_the_back_buffer_and_shows_the_front() {
        let mut b = SurfaceBuffers::<u32>::new();
        b.attach(10);
        assert_eq!(b.attach_back(11), Ok(None));
        b.commit(1).unwrap();
        assert_eq!(b.shown(), Some(&11));
        assert_eq!(b.attach(20), (Some(10), Some(11)));
        assert_eq!(b.shown_index(), 0);
        assert_eq!(b.shown(), Some(&20));
        assert_eq!(b.commit(1), Err(SurfaceError::NotAttached));
    }

    #[test]
    fn letting_go_of_the_drawing_buffer_keeps_the_shown_one() {
        // Shown: the back buffer; the client lets go of buffer 0, which it
        // was drawing into, to grow.
        let mut b = SurfaceBuffers::<u32>::new();
        b.attach(10);
        b.attach_back(11).unwrap();
        b.commit(1).unwrap();
        assert!(b.drop_dead(|&x| x != 10));
        assert_eq!(b.shown(), Some(&11), "the frame on screen stays");
        assert_eq!(b.front(), Some(&11));
        b.check_commit(1).unwrap_err();
        // Shown: buffer 0; the client lets go of the back buffer.
        let mut b = SurfaceBuffers::<u32>::new();
        b.attach(10);
        b.attach_back(11).unwrap();
        b.commit(0).unwrap();
        assert!(b.drop_dead(|&x| x != 11));
        assert_eq!(b.shown(), Some(&10));
        // The shown buffer itself dies: nothing is shown, not the half-drawn other.
        let mut b = SurfaceBuffers::<u32>::new();
        b.attach(10);
        b.attach_back(11).unwrap();
        b.commit(0).unwrap();
        assert!(b.drop_dead(|&x| x != 10));
        assert_eq!(b.shown(), None);
    }

    #[test]
    fn a_dead_shown_back_buffer_is_never_read() {
        let mut b = SurfaceBuffers::<u32>::new();
        b.attach(10);
        b.attach_back(11).unwrap();
        b.commit(1).unwrap();
        assert!(b.drop_dead(|&x| x != 11));
        assert_eq!(b.shown(), None);
        b.commit(0).unwrap();
        assert_eq!(b.shown(), Some(&10));
    }

    /// Seeded interleaving of a double-buffering client and a compositor that
    /// recomposites at arbitrary moments: every read is of the buffer last
    /// committed, never of the buffer the client is drawing into.
    #[test]
    fn compositor_never_reads_the_buffer_the_client_draws() {
        for seed in 1..=64u64 {
            let mut rng = seed;
            let mut next = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };
            let mut b = SurfaceBuffers::<u8>::new();
            b.attach(0);
            b.attach_back(1).unwrap();
            let mut drawing: u8 = 1; // the client owns the buffer not shown
            for _ in 0..500 {
                match next() % 4 {
                    // Compositor recomposites (another window moved, the cursor...).
                    0 | 1 => assert_ne!(b.shown().copied(), Some(drawing), "seed {seed}: read a buffer being drawn"),
                    // Client finishes its frame and commits it, then draws into the other.
                    2 => {
                        b.commit(u32::from(drawing)).unwrap();
                        drawing ^= 1;
                    }
                    // Client resizes: a new front, then a new back; it draws into the back.
                    _ => {
                        b.attach(0);
                        assert_eq!(b.shown().copied(), Some(0));
                        b.attach_back(1).unwrap();
                        drawing = 1;
                    }
                }
            }
        }
    }
}
