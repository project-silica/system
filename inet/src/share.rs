#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payer {
    service: u64,
    program: Option<u64>,
}

impl Payer {
    pub const fn service(service: u64) -> Payer {
        Payer { service, program: None }
    }

    pub const fn lends_to(self, program: u64) -> Payer {
        match self.program {
            Some(_) => self,
            None => Payer { program: Some(program), ..self },
        }
    }
}

fn part(left: usize, held: usize) -> usize {
    (3 * left).saturating_sub(held).div_ceil(4)
}

pub fn may_take(all: usize, holders: impl Iterator<Item = Payer>, payer: Payer) -> bool {
    let (mut total, mut service, mut program) = (0, 0, 0);
    for holder in holders {
        total += 1;
        service += usize::from(holder.service == payer.service);
        program += usize::from(holder == payer);
    }
    let left = part(all.saturating_sub(total), service);
    (if payer.program.is_some() { part(left, program) } else { left }) > 0
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    const ALL: usize = 256;

    fn fill(held: &mut Vec<Payer>, payer: Payer) -> usize {
        let before = held.len();
        while may_take(ALL, held.iter().copied(), payer) {
            held.push(payer);
        }
        held.len() - before
    }

    #[test]
    fn a_service_alone_takes_three_quarters() {
        let mut held = Vec::new();
        assert_eq!(fill(&mut held, Payer::service(1)), 192);
        assert_eq!(fill(&mut held, Payer::service(2)), 48);
        assert_eq!(fill(&mut held, Payer::service(1)), 0);
    }

    #[test]
    fn a_program_leaves_room_for_the_other_programs_of_its_service() {
        let session = Payer::service(1);
        let mut held = Vec::new();
        assert_eq!(fill(&mut held, session.lends_to(10)), 144);
        assert_eq!(fill(&mut held, session.lends_to(11)), 36);
        assert!(fill(&mut held, session.lends_to(12)) > 0);
    }

    #[test]
    fn the_programs_of_one_service_never_take_what_is_left_for_another() {
        let session = Payer::service(1);
        let mut held = Vec::new();
        for program in 10..200 {
            fill(&mut held, session.lends_to(program));
        }
        assert_eq!(held.len(), 192);
        assert_eq!(fill(&mut held, Payer::service(2)), 48);
    }

    #[test]
    fn what_a_program_lends_on_counts_as_its_own() {
        let program = Payer::service(1).lends_to(10);
        assert_eq!(program.lends_to(11), program);
        let mut held = Vec::new();
        assert_eq!(fill(&mut held, program), 144);
        assert_eq!(fill(&mut held, program.lends_to(11).lends_to(12)), 0);
    }

    #[test]
    fn what_is_given_back_can_be_taken_again() {
        let (one, two) = (Payer::service(1), Payer::service(2));
        let mut held = Vec::new();
        fill(&mut held, one);
        fill(&mut held, two);
        held.retain(|h| *h != one);
        assert_eq!(fill(&mut held, two), 144);
    }
}
