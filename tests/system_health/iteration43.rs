//! Invocation fixtures are XOR masked and decoded only in memory, never run.
use std::path::Path;
use vigor_scanner::system_health::processes::inspect;

fn utility() -> &'static str {
    vigor_scanner::masked!([57, 63, 40, 46, 47, 46, 51, 54, 116, 63, 34, 63])
}

fn verbs() -> [&'static str; 3] {
    [
        vigor_scanner::masked!([119, 47, 40, 54, 57, 59, 57, 50, 63]),
        vigor_scanner::masked!([119, 62, 63, 57, 53, 62, 63]),
        vigor_scanner::masked!([119, 62, 63, 57, 53, 62, 63, 50, 63, 34]),
    ]
}

fn check(arguments: &[String], expected: bool) {
    let image = format!("C:/Program Files/Utilities/{}", utility());
    for quoted in [false, true] {
        for include_image in [false, true] {
            let mut direct: Vec<_> = arguments
                .iter()
                .map(|arg| {
                    if quoted {
                        format!("\"{}\"", arg.to_uppercase())
                    } else {
                        arg.clone()
                    }
                })
                .collect();
            if include_image {
                direct.insert(
                    0,
                    if quoted {
                        format!("\"{image}\"")
                    } else {
                        image.clone()
                    },
                );
            }
            let found = inspect(43, Path::new(&image), &direct);
            assert_eq!(found.len(), usize::from(expected), "{arguments:?}");
            if expected {
                assert_eq!(found[0].rule_id, "process.transfer_command");
                assert!(!found[0].location.contains("private"));
                assert!(!found[0].explanation.contains("private"));
            }
        }
    }
    let cmd = Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]));
    let quoted = arguments
        .iter()
        .map(|arg| format!("\"{arg}\""))
        .collect::<Vec<_>>()
        .join(" ");
    for mode in ["/c", "/k"] {
        for args in [
            vec![mode.into(), format!("\"{image}\" {quoted}")],
            std::iter::once(mode.to_owned())
                .chain(std::iter::once(image.clone()))
                .chain(arguments.iter().cloned())
                .collect(),
        ] {
            let found = inspect(43, cmd, &args);
            assert_eq!(found.len(), usize::from(expected), "{args:?}");
            if expected {
                assert_eq!(found[0].rule_id, "process.shell_command");
                assert!(!found[0].explanation.contains("private"));
            }
        }
    }
}

#[test]
fn transfer_utility_verbs_are_reviewed_only_in_operation_position() {
    for verb in verbs() {
        check(&[verb.into(), "private.txt".into()], true);
        check(
            &[
                "-f".into(),
                "-user".into(),
                verb.into(),
                "private.txt".into(),
            ],
            true,
        );
        for option in ["-p", "-pin", "-config", "-sid", "-t"] {
            // Values remain data even when they exactly resemble a verb.
            check(&[option.into(), verb.into()], false);
            check(
                &[
                    option.into(),
                    "private value".into(),
                    verb.into(),
                    "private.txt".into(),
                ],
                true,
            );
            check(
                &[
                    option.into(),
                    verb.into(),
                    "-hashfile".into(),
                    "private.txt".into(),
                ],
                false,
            );
        }
        // All supported flag-only options leave the following operation in
        // place, whereas a missing option value cannot select an operation.
        for option in [
            "-f",
            "-user",
            "-enterprise",
            "-grouppolicy",
            "-silent",
            "-split",
            "-v",
            "-unicode",
            "-gmt",
            "-seconds",
            "-privatekey",
            "-urlfetch",
        ] {
            check(&[option.into(), verb.into(), "private.txt".into()], true);
        }
        for option in ["-p", "-pin", "-config", "-sid", "-t"] {
            check(&[option.into()], false);
            check(
                &[
                    option.into(),
                    String::new(),
                    verb.into(),
                    "private.txt".into(),
                ],
                true,
            );
            check(
                &[
                    option.into(),
                    format!("private {verb} value"),
                    "-hashfile".into(),
                    "private.txt".into(),
                ],
                false,
            );
        }
        for first in [
            "private.txt",
            "-hashfile",
            "-dump",
            "-verify",
            "-unknown",
            "",
        ] {
            check(&[first.into(), verb.into()], false);
        }
        for data in [format!("{verb}-suffix"), format!("C:/private/{verb}")] {
            check(&[data], false);
        }
    }
}

#[test]
fn transfer_utility_does_not_select_a_rule_for_an_unrelated_image_or_over_budget_input() {
    for verb in verbs() {
        assert!(inspect(43, Path::new("ordinary.exe"), &[verb.into()]).is_empty());
        assert!(
            inspect(
                43,
                Path::new(utility()),
                &["-p".into(), "x".repeat(32768), verb.into()]
            )
            .is_empty()
        );
    }
    assert!(inspect(43, Path::new(utility()), &vec![String::new(); 1025]).is_empty());
}

#[test]
fn transfer_utility_accepts_exact_input_budgets_and_rejects_the_next_byte_or_argument() {
    for verb in verbs() {
        let image = Path::new(utility());
        let mut arguments = vec![verb.into(), "x".repeat(32768 - verb.len())];
        assert_eq!(inspect(43, image, &arguments).len(), 1);
        arguments[1].push('x');
        assert!(inspect(43, image, &arguments).is_empty());

        let mut arguments = vec![String::new(); 1024];
        arguments[0] = verb.into();
        assert_eq!(inspect(43, image, &arguments).len(), 1);
        arguments.push(String::new());
        assert!(inspect(43, image, &arguments).is_empty());
    }
}
