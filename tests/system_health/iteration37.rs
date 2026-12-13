//! Invocation review uses only in-memory strings; no utility or payload runs.
use std::path::Path;
use vigor_scanner::system_health::processes::inspect;

fn html_host() -> &'static str {
    vigor_scanner::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63])
}

fn library_host() -> &'static str {
    vigor_scanner::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63])
}

fn script_targets() -> [String; 2] {
    [
        vigor_scanner::masked!([48, 59, 44, 59, 41, 57, 40, 51, 42, 46, 96]),
        vigor_scanner::masked!([44, 56, 41, 57, 40, 51, 42, 46, 96]),
    ]
    .map(|scheme| format!("{scheme}ordinary"))
}

fn check_invocation(host: &str, args: &[String], expected: Option<&str>) {
    let image = format!("C:/Program Files/Utilities/{host}");
    for include_image in [false, true] {
        let mut direct: Vec<_> = args
            .iter()
            .map(|arg| format!("\"{}\"", arg.to_uppercase()))
            .collect();
        if include_image {
            direct.insert(0, format!("\"{image}\""));
        }
        let found = inspect(37, Path::new(&image), &direct);
        assert_eq!(
            found.len(),
            usize::from(expected.is_some()),
            "{host}: {args:?}"
        );
        if let Some(rule) = expected {
            assert_eq!(found[0].rule_id, rule);
            assert!(!found[0].explanation.contains("ordinary"));
            assert!(!found[0].location.contains("ordinary"));
        }
    }
    let cmd = Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]));
    for mode in ["/c", "/k"] {
        let quoted = args
            .iter()
            .map(|arg| format!("\"{arg}\""))
            .collect::<Vec<_>>()
            .join(" ");
        for command in [
            vec![mode.into(), format!("\"{image}\" {quoted}")],
            vec![format!("{mode}{host} {quoted}")],
            std::iter::once(mode.to_owned())
                .chain(std::iter::once(image.clone()))
                .chain(args.iter().cloned())
                .collect(),
        ] {
            let found = inspect(37, cmd, &command);
            assert_eq!(found.len(), usize::from(expected.is_some()), "{command:?}");
            if expected.is_some() {
                assert_eq!(found[0].rule_id, "process.shell_command");
                assert!(!found[0].explanation.contains("ordinary"));
            }
        }
    }
}

#[test]
fn html_host_reviews_remote_and_inline_targets_without_promoting_argument_data() {
    for target in [
        "https://example.invalid/ordinary.hta".into(),
        "http://example.invalid/ordinary.hta".into(),
    ]
    .into_iter()
    .chain(script_targets())
    {
        check_invocation(html_host(), &[target], Some("process.html_command"));
    }
    for data in [
        "https://example.invalid/ordinary.hta".into(),
        "ordinary=https://example.invalid/ordinary.hta".into(),
    ]
    .into_iter()
    .chain(script_targets())
    {
        check_invocation(
            html_host(),
            &["C:/Tools/ordinary.hta".into(), data.clone()],
            None,
        );
        check_invocation(html_host(), &[format!("C:/Tools/{data}")], None);
    }
    check_invocation(html_host(), &[], None);
}

#[test]
fn library_host_reviews_only_the_module_target_and_requires_a_remote_entrypoint() {
    for target in std::iter::once("\\\\server.invalid\\share\\ordinary.dll,Entry".into())
        .chain(script_targets())
    {
        check_invocation(library_host(), &[target], Some("process.library_command"));
    }
    for data in std::iter::once("\\\\server.invalid\\share\\ordinary.dll,Entry".into())
        .chain(script_targets())
    {
        check_invocation(library_host(), &["ordinary.dll,Entry".into(), data], None);
    }
    for target in [
        "ordinary.dll,Entry",
        "ordinary.dll,Entry=\\\\server.invalid\\share\\ordinary.dll",
        "\\\\server.invalid\\share\\ordinary.dll",
        "\\\\server.invalid\\share\\ordinary.dll,",
    ] {
        check_invocation(library_host(), &[target.into()], None);
    }
    check_invocation(library_host(), &[], None);
}

#[test]
fn registration_host_requires_the_install_value_to_start_with_a_remote_scheme() {
    let host = vigor_scanner::masked!([40, 63, 61, 41, 44, 40, 105, 104, 116, 63, 34, 63]);
    let library = vigor_scanner::masked!([41, 57, 40, 53, 56, 48, 116, 62, 54, 54]);
    for scheme in ["https://", "http://"] {
        let target = format!("{scheme}example.invalid/ordinary.txt");
        check_invocation(
            host,
            &[format!("/i:{target}"), library.into()],
            Some("process.registration_command"),
        );
        for data in [
            format!("/i:C:/Tools/{target}"),
            format!("/i:ordinary={target}"),
        ] {
            check_invocation(host, &[data, library.into()], None);
        }
        check_invocation(host, &[format!("/i:{target}"), "ordinary.dll".into()], None);
    }
}
