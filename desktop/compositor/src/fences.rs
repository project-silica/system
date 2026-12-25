use alloc::vec::Vec;

#[derive(Debug)]
pub struct Waiting<F, P> {
    frames: Vec<(u32, F, P)>,
}

impl<F, P> Default for Waiting<F, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F, P> Waiting<F, P> {
    pub const fn new() -> Self {
        Self { frames: Vec::new() }
    }

    pub fn wait(&mut self, surface: u32, fence: F, frame: P) -> Option<P> {
        let older = self.drop_if(surface, |_| true);
        self.frames.push((surface, fence, frame));
        older
    }

    pub fn drop_if(&mut self, surface: u32, unwanted: impl Fn(&P) -> bool) -> Option<P> {
        let at = self.frames.iter().position(|(s, _, p)| *s == surface && unwanted(p))?;
        Some(self.frames.remove(at).2)
    }

    pub fn done(&mut self, mut is_done: impl FnMut(&F) -> bool) -> Vec<(u32, P)> {
        self.frames.extract_if(.., |(_, fence, _)| is_done(fence)).map(|(surface, _, frame)| (surface, frame)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fence_releases_only_the_frame_that_waits_for_it() {
        let mut waiting = Waiting::new();
        for surface in [1, 2, 3] {
            assert_eq!(waiting.wait(surface, surface * 10, "frame"), None);
        }
        assert_eq!(waiting.done(|fence| *fence == 20), [(2, "frame")]);
        assert_eq!(waiting.done(|fence| *fence == 20), []);
        assert_eq!(waiting.done(|_| true), [(1, "frame"), (3, "frame")]);
    }

    #[test]
    fn a_newer_frame_gives_back_the_one_that_waited() {
        let mut waiting = Waiting::new();
        waiting.wait(1, 10, "old");
        waiting.wait(2, 20, "other");
        assert_eq!(waiting.wait(1, 11, "new"), Some("old"));
        assert_eq!(waiting.done(|fence| *fence == 10), []);
        assert_eq!(waiting.drop_if(1, |frame| *frame == "old"), None);
        assert_eq!(waiting.drop_if(1, |frame| *frame == "new"), Some("new"));
        assert_eq!(waiting.done(|_| true), [(2, "other")]);
    }
}
