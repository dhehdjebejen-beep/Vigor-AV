//! Invocation fixtures are decoded in memory; no utility or payload is executed.
use std::path::Path;
use vigor_scanner::system_health::processes::inspect;

fn check(host: &str, args: &[String], expected: Option<&str>) {
    let image = format!("C:/Program Files/Utilities/{host}");
    let direct = inspect(38, Path::new(&image), args);
    assert_eq!(direct.len(), usize::from(expected.is_some()), "{args:?}");
    if let Some(rule) = expected {
        assert_eq!(direct[0].rule_id, rule);
    }
    let cmd = Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]));
    let quoted = args
        .iter()
        .map(|arg| format!("\"{arg}\""))
        .collect::<Vec<_>>()
        .join(" ");
    for mode in ["/c", "/k"] {
        for arguments in [
            vec![mode.into(), format!("\"{image}\" {quoted}")],
            vec![format!("{mode}{host} {quoted}")],
            std::iter::once(mode.to_owned())
                .chain(std::iter::once(image.clone()))
                .chain(args.iter().cloned())
                .collect(),
        ] {
            let found = inspect(38, cmd, &arguments);
            assert_eq!(found.len(), direct.len(), "{arguments:?}");
            if !found.is_empty() {
                assert_eq!(found[0].rule_id, "process.shell_command");
                assert!(!found[0].location.contains("private"));
                assert!(!found[0].explanation.contains("private"));
            }
        }
    }
}

#[test]
fn empty_utility_targets_do_not_promote_later_argument_data_to_code() {
    for (host, data) in [
        (
            vigor_scanner::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63]),
            "https://example.invalid/private.hta",
        ),
        (
            vigor_scanner::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63]),
            "\\\\server.invalid\\share\\private.dll,Entry",
        ),
        (
            vigor_scanner::masked!([45, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]),
            "C:/Temp/private.vbs",
        ),
        (
            vigor_scanner::masked!([57, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]),
            "https://example.invalid/private.vbs",
        ),
    ] {
        check(host, &[String::new(), data.into()], None);
    }
}

#[test]
fn empty_host_option_values_preserve_following_invocation_switches() {
    let host = vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63]);
    let encoded = vigor_scanner::masked!([119, 63, 52, 57]);
    for option in [
        "-WorkingDirectory",
        "-ConfigurationName",
        "-ExecutionPolicy",
    ] {
        check(
            host,
            &[
                option.into(),
                String::new(),
                encoded.into(),
                "aW5lcnQ=".into(),
            ],
            Some("process.script_command"),
        );
        check(
            host,
            &[option.into(), String::new(), "-NoProfile".into()],
            None,
        );
    }
    check(
        host,
        &[
            "-File".into(),
            String::new(),
            encoded.into(),
            "aW5lcnQ=".into(),
        ],
        None,
    );
}

#[test]
fn empty_first_cmd_command_never_selects_a_later_program_as_the_invocation() {
    let host = vigor_scanner::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63]);
    let cmd = Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]));
    for mode in ["/c", "/k"] {
        for args in [
            vec![
                mode.into(),
                String::new(),
                host.into(),
                "https://example.invalid/private".into(),
            ],
            vec![format!("{mode}\"\" {host} https://example.invalid/private")],
            vec![
                mode.into(),
                format!("\"\" & {host} https://example.invalid/private"),
            ],
        ] {
            assert!(inspect(38, cmd, &args).is_empty(), "{args:?}");
        }
    }
}
