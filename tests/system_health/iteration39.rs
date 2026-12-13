//! Bounded invocation review only; indicators are decoded in memory, never run.
use std::path::Path;
use vigor_scanner::system_health::processes::inspect;

fn shell() -> &'static str {
    vigor_scanner::masked!([42, 45, 41, 50, 116, 63, 34, 63])
}

fn cmd() -> &'static Path {
    Path::new(vigor_scanner::masked!([57, 55, 62, 116, 63, 34, 63]))
}

#[test]
fn cmd_semicolons_preserve_inline_script_evidence_in_the_first_invocation() {
    let dynamic = vigor_scanner::masked!([51, 63, 34]);
    let code = format!("Write-Output ordinary;{dynamic} ordinary");
    let args = vec!["-Command".into(), code.clone()];
    assert_eq!(inspect(39, Path::new(shell()), &args).len(), 1);
    for mode in ["/c", "/k"] {
        for args in [
            vec![mode.into(), format!("{} -Command {code}", shell())],
            vec![format!("{mode}{} -Command {code}", shell())],
            vec![mode.into(), shell().into(), "-Command".into(), code.clone()],
            vec![mode.into(), format!("{} -Command \"{code}\"", shell())],
        ] {
            let found = inspect(39, cmd(), &args);
            assert_eq!(found.len(), 1, "{mode}");
            assert_eq!(found[0].rule_id, "process.shell_command");
            assert!(!found[0].explanation.contains(&code));
            assert!(!found[0].location.contains(&code));
        }
    }
}

#[test]
fn cmd_semicolons_in_host_option_values_preserve_later_invocation_flags() {
    let dynamic = vigor_scanner::masked!([51, 63, 34]);
    for mode in ["/c", "/k"] {
        for option in [
            "-WorkingDirectory",
            "-ConfigurationName",
            "-ExecutionPolicy",
        ] {
            // A semicolon is an ordinary CMD argument character, including
            // before whitespace. The following words remain a local script's
            // arguments rather than an implicit inline interpreter command.
            let command = format!(
                "{} {option} ordinary;value -File local.ps1 {dynamic}",
                shell()
            );
            assert!(inspect(39, cmd(), &[mode.into(), command]).is_empty());
            let encoded = vigor_scanner::masked!([119, 63, 52, 57]);
            let command = format!("{} {option} ordinary;value {encoded} aW5lcnQ=", shell());
            assert_eq!(inspect(39, cmd(), &[mode.into(), command]).len(), 1);
        }
        for boundary in ['&', '|', '(', ')'] {
            let command = format!(
                "echo ordinary {boundary} {} -Command {dynamic} ordinary",
                shell()
            );
            assert!(inspect(39, cmd(), &[mode.into(), command]).is_empty());
        }
        let command = format!("echo ordinary;{} -Command {dynamic} ordinary", shell());
        assert!(inspect(39, cmd(), &[mode.into(), command]).is_empty());
    }
}

#[test]
fn cmd_native_image_paths_with_spaces_and_semicolons_remain_one_program() {
    let image = format!("C:/Program Files;Utilities/{}", shell());
    let encoded = vigor_scanner::masked!([119, 63, 52, 57]);
    let args = [encoded.into(), "aW5lcnQ=".into()];
    assert_eq!(inspect(39, Path::new(&image), &args).len(), 1);
    for mode in ["/c", "/k"] {
        for args in [
            vec![
                mode.into(),
                image.clone(),
                encoded.into(),
                "aW5lcnQ=".into(),
            ],
            vec![mode.into(), format!("\"{image}\" {encoded} aW5lcnQ=")],
        ] {
            let found = inspect(39, cmd(), &args);
            assert_eq!(found.len(), 1, "{mode}");
            assert_eq!(found[0].rule_id, "process.shell_command");
        }
    }
}
