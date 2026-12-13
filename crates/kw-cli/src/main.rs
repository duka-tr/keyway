//! `kw` — the command-line interface.
//!
//! Every user-visible string comes from `kw-i18n`; the brand comes from `kw-branding`.
//! `cargo xtask i18n` rejects string literals with words in print macros in this crate.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, ArgAction, Command};
use kw_branding::Branding;
use kw_i18n::{BrandTerms, FluentArgs, Localizer, Options, SHIPPED_LOCALES, resolve_locale};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const BIN_NAME: &str = "kw";

/// Exit codes.
const EXIT_OK: u8 = 0;
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let code = run(&args, &mut stdout.lock(), &mut stderr.lock());
    ExitCode::from(code)
}

fn run(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let resolution = resolve_locale(prescan_lang(args).as_deref());
    let locale = resolution.locale;

    let l = localizer(locale, &Branding::default_pack());

    if let Some(requested) = resolution.unsupported_request {
        let mut a = FluentArgs::new();
        a.set("locale", requested);
        let _ = writeln!(err, "{}", l.msg_args("cli-error-unknown-locale", &a));
    }

    let mut command = build_command(&l);
    let matches = match command.try_get_matches_from_mut(args) {
        Ok(m) => m,
        Err(e) => return report_parse_error(&l, &e, out, err),
    };

    if matches.get_flag("version") {
        let _ = writeln!(out, "{}", version_line(&l));
        return EXIT_OK;
    }
    match matches.subcommand() {
        Some(("about", _)) => about(&l, out),
        Some(("version", _)) => {
            let _ = writeln!(out, "{}", version_line(&l));
            EXIT_OK
        }
        _ => {
            let _ = write!(out, "{}", command.render_help());
            EXIT_OK
        }
    }
}

fn localizer(locale: &str, branding: &Branding) -> Localizer {
    let terms = BrandTerms {
        product_name: branding.product_name.clone(),
        tagline: branding.tagline_for(locale).to_owned(),
        vendor_name: branding.vendor_name.clone(),
    };
    // Locale files are validated by tests; a failure here is a build defect.
    #[allow(clippy::expect_used)]
    Localizer::new(locale, &terms, Options { isolating: false })
        .expect("shipped locale files are valid")
}

/// Find `--lang <x>` / `--lang=x` before clap runs, because help text depends on it.
fn prescan_lang(args: &[OsString]) -> Option<String> {
    let mut iter = args.iter().skip(1).filter_map(|a| a.to_str());
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("--lang=") {
            return Some(value.to_owned());
        }
        if arg == "--lang" {
            return iter.next().map(str::to_owned);
        }
    }
    None
}

fn version_line(l: &Localizer) -> String {
    let mut a = FluentArgs::new();
    a.set("version", VERSION);
    l.msg_args("cli-version-line", &a)
}

fn build_command(l: &Localizer) -> Command {
    let template = format!(
        "{title}\n{{about}}\n\n{usage}: {{usage}}\n\n{commands}:\n{{subcommands}}\n\n{options}:\n{{options}}\n",
        title = version_line(l),
        usage = l.msg("cli-usage-heading"),
        commands = l.msg("cli-commands-heading"),
        options = l.msg("cli-options-heading"),
    );
    Command::new(BIN_NAME)
        .bin_name(BIN_NAME)
        .about(l.msg("cli-description"))
        .override_usage(format!(
            "{BIN_NAME} [{}] [{}]",
            l.msg("cli-usage-options-placeholder"),
            l.msg("cli-usage-command-placeholder")
        ))
        .help_template(template)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .action(ArgAction::Help)
                .help(l.msg("cli-help-flag"))
                .global(true),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::SetTrue)
                .help(l.msg("cli-version-flag")),
        )
        .arg(
            Arg::new("lang")
                .long("lang")
                .value_name(l.msg("cli-lang-value"))
                .help(l.msg("cli-lang-flag"))
                .global(true),
        )
        .subcommand(Command::new("about").about(l.msg("cli-about-command")))
        .subcommand(Command::new("version").about(l.msg("cli-version-command")))
}

fn report_parse_error(
    l: &Localizer,
    e: &clap::Error,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match e.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            let _ = write!(out, "{}", e.render());
            EXIT_OK
        }
        ErrorKind::InvalidSubcommand => {
            let command = match e.get(ContextKind::InvalidSubcommand) {
                Some(ContextValue::String(s)) => s.clone(),
                _ => String::new(),
            };
            let mut a = FluentArgs::new();
            a.set("command", command);
            let _ = writeln!(err, "{}", l.msg_args("cli-error-unknown-command", &a));
            EXIT_USAGE
        }
        _ => {
            let _ = writeln!(err, "{}", l.msg("cli-error-invalid-arguments"));
            EXIT_USAGE
        }
    }
}

fn about(l: &Localizer, out: &mut dyn Write) -> u8 {
    let mut version = FluentArgs::new();
    version.set("version", VERSION);
    let mut count = FluentArgs::new();
    count.set("count", SHIPPED_LOCALES.len());
    let lines = [
        version_line(l),
        l.msg("cli-about-tagline"),
        l.msg_args("cli-about-version", &version),
        l.msg("cli-about-vendor"),
        l.msg_args("cli-about-languages", &count),
    ];
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    EXIT_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn prescan_finds_lang_forms() {
        assert_eq!(
            prescan_lang(&os(&["kw", "--lang", "tr", "about"])),
            Some("tr".into())
        );
        assert_eq!(
            prescan_lang(&os(&["kw", "about", "--lang=en"])),
            Some("en".into())
        );
        assert_eq!(prescan_lang(&os(&["kw", "--", "--lang", "tr"])), None);
        assert_eq!(prescan_lang(&os(&["kw"])), None);
    }
}
