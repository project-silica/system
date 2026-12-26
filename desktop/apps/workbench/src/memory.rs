const OWN: u64 = 160 << 20;
const BESIDE: u64 = 320 << 20;
const LEAST: u64 = 4 << 20;
const OPENING: u64 = 32 << 20;

pub fn own(all: u64) -> u64 {
    OWN.min(all / 4)
}

pub fn has_room_to_open(free: u64, program: u64) -> bool {
    free.saturating_sub(program.saturating_mul(2)) >= OPENING
}

pub fn of_a_program(own: u64, free: u64) -> Option<u64> {
    let spare = free.saturating_sub(own);
    Some(spare - BESIDE.min(spare / 8)).filter(|memory| *memory >= LEAST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_workbench_keeps_its_own_however_many_programs_run() {
        for all in [64 << 20, 1 << 30, 4 << 30, 64 << 30] {
            let own = own(all);
            assert!(own >= 16 << 20 && own <= all / 4);
            let (mut free, mut programs) = (all, 0);
            while let Some(memory) = of_a_program(own, free) {
                free -= memory;
                programs += 1;
            }
            assert!(free >= own && programs >= 2, "{programs} programs leave {free} of {all}");
        }
        assert_eq!(of_a_program(0, LEAST - 1), None);
    }

    #[test]
    fn a_second_tab_can_open_the_largest_tool_and_no_tab_uses_the_last_memory() {
        let (all, rustc) = (4 << 30, 200 << 20);
        let own = own(all);
        let beside = all - of_a_program(own, all).unwrap();
        assert!(has_room_to_open(beside, rustc));
        assert!(!has_room_to_open(2 * rustc, rustc) && !has_room_to_open(own, rustc) && !has_room_to_open(all, u64::MAX));
    }

    #[test]
    fn the_first_program_has_nearly_all() {
        let all = 4 << 30;
        assert!(of_a_program(own(all), all).unwrap() > all / 10 * 9 - OWN);
    }
}
