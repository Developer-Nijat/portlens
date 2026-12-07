//! PortLens firewall helper.
//!
//! Windows starts this program with administrator rights only after the user approves the
//! prompt that PortLens triggers for a confirmed change. It accepts exactly one argument
//! pair, `--op <hex>`, holding one [`HelperOp`]: create a PortLens block rule, or enable,
//! disable or remove a rule in the PortLens group. Anything else is refused. It runs no
//! other program, reads no file and exits with a [`HelperOutcome`] code; the app verifies
//! the result by reading the rule back.
#![windows_subsystem = "windows"]

use portlens_core::firewall::{HelperOp, HelperOutcome};

fn run(args: &[String]) -> HelperOutcome {
    match args {
        [_, flag, hex] if flag == "--op" => match HelperOp::decode(hex) {
            Ok(op) => portlens_platform::firewall_apply(&op),
            Err(_) => HelperOutcome::Invalid,
        },
        _ => HelperOutcome::Invalid,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let outcome = run(&args);
    std::process::exit(i32::try_from(outcome.code()).unwrap_or(7));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anything_but_one_encoded_operation_is_refused() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert_eq!(run(&s(&["h"])), HelperOutcome::Invalid);
        assert_eq!(run(&s(&["h", "--op"])), HelperOutcome::Invalid);
        assert_eq!(run(&s(&["h", "--other", "00"])), HelperOutcome::Invalid);
        assert_eq!(run(&s(&["h", "--op", "not-hex"])), HelperOutcome::Invalid);
        let foreign = HelperOp::Remove {
            name: "Core Networking - DNS (UDP-Out)".into(),
        };
        assert_eq!(
            run(&s(&["h", "--op", &foreign.encode()])),
            HelperOutcome::Invalid
        );
    }
}
