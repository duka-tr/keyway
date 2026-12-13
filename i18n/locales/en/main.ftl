# Keyway — source locale (en).
# Brand terms (-product-name, -product-tagline, -vendor-name) are injected at runtime
# from the active branding pack. Never write the brand name literally.

## CLI: help screen

# Short description of the CLI, shown at the top of `kw --help`.
cli-description = Credentials, logins and connections for every system you work with.
# Heading before the usage line in help output.
cli-usage-heading = Usage
# Heading before the list of subcommands in help output.
cli-commands-heading = Commands
# Heading before the list of options in help output.
cli-options-heading = Options
# Help text of the --help flag.
cli-help-flag = Print help
# Help text of the --version flag.
cli-version-flag = Print version
# Help text of the --lang option. Locale codes are not translated.
cli-lang-flag = Interface language, for example en or tr
# Placeholder for the --lang value in help output (shown in upper case).
cli-lang-value = LOCALE
# Placeholders in the usage line: kw [OPTIONS] [COMMAND]
cli-usage-options-placeholder = OPTIONS
cli-usage-command-placeholder = COMMAND
# Help text of the `about` subcommand.
cli-about-command = Show product information
# Help text of the `version` subcommand.
cli-version-command = Show the version

## CLI: `kw about` and `kw version`

# One-line version output. $version is a semantic version such as 0.1.0.
cli-version-line = { -product-name } { $version }
# Second line of `kw about`.
cli-about-tagline = { -product-tagline }
# $version is a semantic version such as 0.1.0.
cli-about-version = Version { $version }
# Publisher of the product.
cli-about-vendor = Publisher: { -vendor-name }
# $count is the number of interface languages shipped.
cli-about-languages = { $count ->
    [one] { $count } interface language available
   *[other] { $count } interface languages available
}

## CLI: errors

# $command is what the user typed.
cli-error-unknown-command = Unknown command: { $command }
# Generic argument error. `kw --help` is a literal command, do not translate it.
cli-error-invalid-arguments = Invalid arguments. Run `kw --help` to see the usage.
# $locale is the code the user asked for.
cli-error-unknown-locale = Unsupported interface language: { $locale }. Falling back to English.
# $reason is a technical, untranslated explanation.

## Desktop: tray menu

tray-open = Open panel
tray-lock = Lock vault
tray-quit = Quit

## Desktop: file dialogs

dialog-filter-package = { -product-name } share package
dialog-filter-csv = CSV (Excel)
dialog-filter-all = Supported files
