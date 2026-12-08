use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "pass",
    about = "The standard Unix password manager, rewritten in Rust.\n\n  pass <name>          show password (default command)\n  pass <name> --clip   copy to clipboard",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Cmd>,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Initialize the password store with a GPG key ID
    Init {
        /// GPG key IDs to encrypt with
        #[arg(required = true)]
        gpg_ids: Vec<String>,
        /// Initialize a subfolder with its own .gpg-id
        #[arg(long, short = 'p')]
        path: Option<String>,
    },
    /// List passwords
    #[command(alias = "list")]
    Ls {
        /// Subfolder to list
        subfolder: Option<String>,
    },
    /// Show existing password (default: `pass <name>` runs this)
    Show {
        /// Password name (or subfolder to list)
        name: String,
        /// Copy to clipboard instead of printing
        #[arg(long, short = 'c')]
        clip: bool,
        /// Display as QR code
        #[arg(long, short = 'q')]
        qrcode: bool,
        /// Line number to copy/encode (default: 1)
        #[arg(long, short = 'n', default_value = "1")]
        line: usize,
    },
    /// Insert a new password
    #[command(alias = "add")]
    Insert {
        /// Password name
        name: String,
        /// Echo typed characters
        #[arg(long, short = 'e')]
        echo: bool,
        /// Read multi-line input until EOF
        #[arg(long, short = 'm')]
        multiline: bool,
        /// Overwrite existing without confirmation
        #[arg(long, short = 'f')]
        force: bool,
    },
    /// Generate a random password
    Generate {
        /// Password name
        name: String,
        /// Password length (default: 25 or $PASSWORD_STORE_GENERATED_LENGTH)
        length: Option<usize>,
        /// Use only alphanumeric characters
        #[arg(long, short = 'n')]
        no_symbols: bool,
        /// Copy generated password to clipboard
        #[arg(long, short = 'c')]
        clip: bool,
        /// Display generated password as QR code
        #[arg(long, short = 'q')]
        qrcode: bool,
        /// Replace only the first line of an existing entry
        #[arg(long, short = 'i')]
        in_place: bool,
        /// Overwrite existing without confirmation
        #[arg(long, short = 'f')]
        force: bool,
    },
    /// Remove a password or directory
    #[command(aliases = ["delete", "remove"])]
    Rm {
        /// Password name or directory
        name: String,
        /// Remove directory recursively
        #[arg(long, short = 'r')]
        recursive: bool,
        /// Remove without confirmation
        #[arg(long, short = 'f')]
        force: bool,
    },
    /// Show password names matching a pattern
    #[command(alias = "search")]
    Find {
        /// Pattern(s) to search (case-insensitive substring)
        #[arg(required = true)]
        patterns: Vec<String>,
    },
    /// Edit a password in $EDITOR
    Edit {
        /// Password name
        name: String,
    },
    /// Copy a password to a new path
    #[command(alias = "copy")]
    Cp {
        /// Source password name
        old_path: String,
        /// Destination password name
        new_path: String,
        /// Overwrite existing without confirmation
        #[arg(long, short = 'f')]
        force: bool,
    },
    /// Move or rename a password
    #[command(alias = "rename")]
    Mv {
        /// Source password name
        old_path: String,
        /// Destination password name
        new_path: String,
        /// Overwrite existing without confirmation
        #[arg(long, short = 'f')]
        force: bool,
    },
    /// Run a git command inside the password store
    Git {
        /// git arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Search inside decrypted password files
    Grep {
        /// grep-compatible arguments: [-i] [-E] [--] <pattern>
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage one-time-password (OTP) tokens (pass-otp compatible)
    Otp(OtpArgs),
    /// Generate a shell completion script
    Completion {
        /// Shell to generate completion for: bash, zsh, fish, powershell, elvish
        shell: String,
    },
}

/// `pass otp [code] [--clip] [--quiet] <name>` or `pass otp <subcommand>`
#[derive(Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct OtpArgs {
    #[command(subcommand)]
    pub action: Option<OtpCmd>,
    #[command(flatten)]
    pub code: OtpCodeArgs,
}

#[derive(Args)]
pub struct OtpCodeArgs {
    /// Password name holding the otpauth:// URI
    #[arg(required = true)]
    pub name: Option<String>,
    /// Copy the code to the clipboard instead of printing it
    #[arg(long, short = 'c')]
    pub clip: bool,
    /// Do not print the git output of a HOTP counter update
    #[arg(long, short = 'q')]
    pub quiet: bool,
}

#[derive(Subcommand)]
pub enum OtpCmd {
    /// Generate an OTP code (default)
    #[command(alias = "show")]
    Code(OtpCodeArgs),
    /// Prompt for and insert a new OTP key (accepts input from stdin)
    #[command(alias = "add")]
    Insert {
        /// Password name (default: issuer/account from the URI label)
        name: Option<String>,
        /// Overwrite an existing entry without confirmation
        #[arg(long, short = 'f')]
        force: bool,
        /// Echo the input
        #[arg(long, short = 'e')]
        echo: bool,
        /// Prompt for a bare secret instead of a URI (SHA1, 30 s, 6 digits)
        #[arg(long, short = 's')]
        secret: bool,
        /// Issuer for --secret
        #[arg(long, short = 'i')]
        issuer: Option<String>,
        /// Account for --secret
        #[arg(long, short = 'a')]
        account: Option<String>,
        /// Folder to put the derived issuer/account name under
        #[arg(long, short = 'p', value_name = "PATH")]
        path: Option<String>,
    },
    /// Append an OTP key URI to an existing password file
    Append {
        /// Password name
        name: String,
        /// Replace an existing OTP key without confirmation
        #[arg(long, short = 'f')]
        force: bool,
        /// Echo the input
        #[arg(long, short = 'e')]
        echo: bool,
        /// Prompt for a bare secret instead of a URI (SHA1, 30 s, 6 digits)
        #[arg(long, short = 's')]
        secret: bool,
        /// Issuer for --secret
        #[arg(long, short = 'i')]
        issuer: Option<String>,
        /// Account for --secret
        #[arg(long, short = 'a')]
        account: Option<String>,
    },
    /// Display the key URI stored in a password file
    Uri {
        /// Password name
        name: String,
        /// Copy the URI to the clipboard
        #[arg(long, short = 'c')]
        clip: bool,
        /// Display the URI as a QR code
        #[arg(long, short = 'q')]
        qrcode: bool,
    },
    /// Test whether a URI is a valid OTP key URI
    Validate {
        uri: String,
    },
    /// Print the pass-otp version this implements
    #[command(long_flag = "version")]
    Version,
}
