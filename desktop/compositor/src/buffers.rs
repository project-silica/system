use silica_protocols::ui::surface::Error as SurfaceError;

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
    pub const fn new() -> Self {
        Self { front: None, back: None, shown: 0 }
    }

    pub fn attach(&mut self, buffer: B) -> (Option<B>, Option<B>) {
        let old = (self.front.replace(buffer), self.back.take());
        self.shown = 0;
        old
    }

    pub fn attach_back(&mut self, buffer: B) -> Result<Option<B>, SurfaceError> {
        if self.front.is_none() {
            return Err(SurfaceError::NotAttached);
        }
        Ok(self.back.replace(buffer))
    }

    pub fn check_commit(&self, buffer: u32) -> Result<(), SurfaceError> {
        match buffer {
            0 if self.front.is_some() => Ok(()),
            1 if self.back.is_some() => Ok(()),
            0 | 1 => Err(SurfaceError::NotAttached),
            _ => Err(SurfaceError::Outside),
        }
    }

    pub fn commit(&mut self, buffer: u32) -> Result<(), SurfaceError> {
        self.check_commit(buffer)?;
        self.shown = buffer as u8;
        Ok(())
    }

    pub fn shown(&self) -> Option<&B> {
        if self.shown == 1 { self.back.as_ref() } else { self.front.as_ref() }
    }

    pub fn front(&self) -> Option<&B> {
        self.front.as_ref()
    }

    pub const fn shown_index(&self) -> u8 {
        self.shown
    }

    pub const fn is_attached(&self) -> bool {
        self.front.is_some()
    }

    pub fn drop_dead(&mut self, alive: impl Fn(&B) -> bool) -> bool {
        let front_dead = self.front.as_ref().is_some_and(|b| !alive(b));
        let back_dead = self.back.as_ref().is_some_and(|b| !alive(b));
        if back_dead {
            self.back = None;
        }
        if front_dead {
            self.front = None;
            if self.shown == 1 && self.back.is_some() {
                self.front = self.back.take();
            } else {
                self.back = None;
            }
            self.shown = 0;
        }
        front_dead || back_dead
    }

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
        let mut b = SurfaceBuffers::<u32>::new();
        b.attach(10);
        b.attach_back(11).unwrap();
        b.commit(1).unwrap();
        assert!(b.drop_dead(|&x| x != 10));
        assert_eq!(b.shown(), Some(&11), "the frame on screen stays");
        assert_eq!(b.front(), Some(&11));
        b.check_commit(1).unwrap_err();
        let mut b = SurfaceBuffers::<u32>::new();
        b.attach(10);
        b.attach_back(11).unwrap();
        b.commit(0).unwrap();
        assert!(b.drop_dead(|&x| x != 11));
        assert_eq!(b.shown(), Some(&10));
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
            let mut drawing: u8 = 1;
            for _ in 0..500 {
                match next() % 4 {
                    0 | 1 => assert_ne!(b.shown().copied(), Some(drawing), "seed {seed}: read a buffer being drawn"),
                    2 => {
                        b.commit(u32::from(drawing)).unwrap();
                        drawing ^= 1;
                    }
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
