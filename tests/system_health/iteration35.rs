use std::path::Path;
use vigor_scanner::system_health::processes::inspect;

fn script_hosts() -> [&'static str; 2] {
    [
        vigor_scanner::masked!([45, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]),
        vigor_scanner::masked!([57, 41, 57, 40, 51, 42, 46, 116, 63, 34, 63]),
    ]
}

#[test]
fn both_script_hosts_review_only_the_script_target_and_keep_arguments_private() {
    for host in script_hosts() {
        let image = format!("C:/Windows/System32/{host}");
        for target in [
            "https://example.invalid/ordinary.vbs",
            "C:\\Users\\Fixture\\Temp\\ordinary.vbs",
            "C:/Users/Fixture/Temp/ordinary.vbs",
        ] {
            for include_image in [false, true] {
                let mut args = vec!["//B".into(), "//Nologo".into(), target.into()];
                if include_image {
                    args.insert(0, image.clone());
                }
                let found = inspect(35, Path::new(&image), &args);
                assert_eq!(found.len(), 1, "{host}: {target}");
                assert_eq!(found[0].rule_id, "process.script_host_command");
                assert!(!found[0].explanation.contains(target));
                assert!(!found[0].location.contains(target));
            }
        }
        for args in [
            vec!["//B", "C:/Tools/ordinary.vbs", "https://example.invalid"],
            vec!["C:/Tools/ordinary.vbs", "C:/Users/Fixture/Temp/private.txt"],
            vec!["C:/Tools/temperate/ordinary.vbs"],
            vec!["//Nologo"],
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert!(inspect(35, Path::new(&image), &args).is_empty());
            assert!(inspect(35, Path::new("browser.exe"), &args).is_empty());
        }
    }
}

fn utility_cases() -> Vec<(&'static str, Vec<String>)> {
    let mut cases: Vec<_> = script_hosts()
        .into_iter()
        .map(|host| (host, vec!["//Nologo".into(), "C:/Temp/ordinary.vbs".into()]))
        .collect();
    cases.extend([
        (
            vigor_scanner::masked!([55, 41, 50, 46, 59, 116, 63, 34, 63]),
            vec!["https://example.invalid/ordinary.txt".into()],
        ),
        (
            vigor_scanner::masked!([57, 63, 40, 46, 47, 46, 51, 54, 116, 63, 34, 63]),
            vec![
                vigor_scanner::masked!([119, 62, 63, 57, 53, 62, 63]).into(),
                "ordinary.txt".into(),
            ],
        ),
        (
            vigor_scanner::masked!([40, 63, 61, 41, 44, 40, 105, 104, 116, 63, 34, 63]),
            vec![
                "/i:https://example.invalid/ordinary.txt".into(),
                vigor_scanner::masked!([41, 57, 40, 53, 56, 48, 116, 62, 54, 54]).into(),
            ],
        ),
        (
            vigor_scanner::masked!([40, 47, 52, 62, 54, 54, 105, 104, 116, 63, 34, 63]),
            vec!["\\\\server.invalid\\share\\ordinary.dll,Entry".into()],
        ),
    ]);
    cases
}

#[test]
fn cmd_wrappers_reuse_each_direct_utility_rule_without_promoting_argument_data() {
    let cmd = Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]));
    for (host, args) in utility_cases() {
        assert_eq!(inspect(35, Path::new(host), &args).len(), 1);
        for program in [host.to_owned(), host.trim_end_matches(".exe").into()] {
            for mode in ["/c", "/k"] {
                let command = format!("{program} {}", args.join(" "));
                let wrapped = vec!["/d".into(), mode.into(), command.clone()];
                let found = inspect(35, cmd, &wrapped);
                assert_eq!(found.len(), 1, "{program}: {mode}");
                assert_eq!(found[0].rule_id, "process.shell_command");
                assert!(!found[0].explanation.contains("example.invalid"));
                assert!(inspect(35, cmd, &[mode.into(), format!("echo {command}")]).is_empty());
                assert!(
                    inspect(35, cmd, &[mode.into(), format!("ordinary.exe & {command}")])
                        .is_empty()
                );
                assert!(
                    inspect(35, cmd, &["ordinary.cmd".into(), mode.into(), command]).is_empty()
                );
            }
        }
        // Exercise both a quoted command string and already-separated native argv.
        let program = format!("C:\\Program Files\\Utilities\\{host}");
        let mut split = vec!["/c".into(), program.clone()];
        split.extend(args.clone());
        assert_eq!(inspect(35, cmd, &split).len(), 1);
        let quoted = format!("\"{program}\" {}", args.join(" "));
        assert_eq!(inspect(35, cmd, &["/c".into(), quoted]).len(), 1);
    }
}

#[test]
fn cmd_script_arguments_and_nested_shells_remain_outside_the_reviewed_invocation() {
    let cmd = Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]));
    for host in script_hosts() {
        let command = format!("{host} C:/Tools/ordinary.vbs https://example.invalid");
        assert!(inspect(35, cmd, &["/c".into(), command]).is_empty());
        let nested = format!("{} /c {host} C:/Temp/ordinary.vbs", cmd.display());
        assert!(inspect(35, cmd, &["/c".into(), nested]).is_empty());
    }
}
