//! `pass otp` — the pass-otp extension, built in.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::cli::{OtpArgs, OtpCmd, OtpCodeArgs};
use crate::{clipboard, gpg::Gpg, otp, qrcode, store::Store};

pub fn run(store: &Store, gpg_opts: Vec<String>, clip_time: u64, args: OtpArgs) -> Result<()> {
    let action = args.action.unwrap_or(OtpCmd::Code(args.code));

    // These need neither the store nor gpg.
    match &action {
        OtpCmd::Validate { uri } => return otp::parse(uri).map(drop),
        OtpCmd::Version => {
            println!(
                "pass otp {} - Manage one-time-password (OTP) tokens.",
                otp::EXTENSION_VERSION
            );
            return Ok(());
        }
        _ => {}
    }

    store.assert_exists()?;
    let gpg = Gpg::find(gpg_opts)?;
    let ctx = Ctx { store, gpg: &gpg, clip_time };

    match action {
        OtpCmd::Code(OtpCodeArgs { name, clip, quiet }) => {
            ctx.code(name.as_deref().unwrap_or_default(), clip, quiet)
        }
        OtpCmd::Insert { name, force, echo, secret, issuer, account, path } => {
            let input = Input { echo, secret, issuer, account };
            ctx.insert(name, path, force, input)
        }
        OtpCmd::Append { name, force, echo, secret, issuer, account } => {
            let input = Input { echo, secret, issuer, account };
            ctx.append(&name, force, input)
        }
        OtpCmd::Uri { name, clip, qrcode } => ctx.uri(&name, clip, qrcode),
        OtpCmd::Validate { .. } | OtpCmd::Version => unreachable!(),
    }
}

/// How to read the token: a URI, or a bare secret plus label parts.
struct Input {
    echo: bool,
    secret: bool,
    issuer: Option<String>,
    account: Option<String>,
}

struct Ctx<'a> {
    store: &'a Store,
    gpg: &'a Gpg,
    clip_time: u64,
}

impl Ctx<'_> {
    fn code(&self, name: &str, clip: bool, quiet: bool) -> Result<()> {
        let (path, file, contents) = self.show(name)?;
        let Some(uri) = otp::find_uri(&contents) else {
            bail!("{path}: OTP secret not found.");
        };
        let token = otp::parse(uri)?;

        let code = match (token.kind, token.counter) {
            (otp::Kind::Totp, _) | (otp::Kind::Hotp, None) => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                token.generate(token.time_step(now))
            }
            (otp::Kind::Hotp, Some(counter)) => {
                let next = counter.checked_add(1).context("HOTP counter overflow")?;
                let code = token.generate(next);
                if code.is_ok() {
                    let replaced = otp::replace_uri(&contents, &otp::with_counter(&token.uri, next));
                    self.save(&file, &replaced, &format!("Increment HOTP counter for {path}."), quiet)?;
                }
                code
            }
        }
        .with_context(|| format!("{path}: failed to generate OTP code."))?;

        if clip {
            self.clip(&code, &format!("OTP code for {path}"))
        } else {
            println!("{code}");
            Ok(())
        }
    }

    fn insert(&self, name: Option<String>, prefix: Option<String>, force: bool, input: Input) -> Result<()> {
        let name = name.map(|n| n.trim_end_matches('/').to_string());
        if prefix.is_some() && name.is_some() {
            bail!("--path only applies to the path built from the URI label, not to a pass-name.");
        }

        let token = read_token(name.as_deref().unwrap_or("this token"), &input)?;

        let derived = name.is_none();
        let path = name.unwrap_or_else(|| {
            let label = token.default_name();
            match prefix.as_deref().map(|p| p.trim_end_matches('/')) {
                Some(p) if !p.is_empty() => format!("{p}/{label}"),
                _ => label,
            }
        });
        check_portable(&path)?;
        let file = self.store.pass_file(&path)?;

        if derived {
            yesno(&format!("Insert into {path}?"))?;
        }
        if !force && file.exists() {
            yesno(&format!("An entry already exists for {path}. Overwrite it?"))?;
        }

        self.save(&file, &format!("{}\n", token.uri), &format!("Add OTP secret for {path} to store."), false)
    }

    fn append(&self, name: &str, force: bool, input: Input) -> Result<()> {
        let (path, file, contents) = self.show(name)?;

        let existing = otp::find_uri(&contents).is_some();
        if existing && !force {
            yesno(&format!("An OTP secret already exists for {path}. Overwrite it?"))?;
        }

        let token = read_token(&path, &input)?;
        let message = if existing {
            format!("Replace OTP secret for {path}.")
        } else {
            format!("Append OTP secret for {path}.")
        };
        self.save(&file, &otp::replace_uri(&contents, &token.uri), &message, false)
    }

    fn uri(&self, name: &str, clip: bool, show_qr: bool) -> Result<()> {
        let (path, _, contents) = self.show(name)?;
        let Some(uri) = otp::find_uri(&contents) else {
            bail!("{path}: OTP secret not found.");
        };
        let token = otp::parse(uri)?;

        if clip {
            self.clip(&token.uri, &format!("OTP key URI for {path}"))
        } else if show_qr {
            qrcode::print_qrcode(&token.uri)
        } else {
            println!("{}", token.uri);
            Ok(())
        }
    }

    /// Decrypt a passfile: (pass-name, file, contents without trailing newlines).
    fn show(&self, name: &str) -> Result<(String, PathBuf, String)> {
        let path = name.trim_end_matches('/').to_string();
        let file = self.store.pass_file(&path)?;
        if !file.is_file() {
            bail!("{path}: passfile not found.");
        }
        let data = self.gpg.decrypt(&file).with_context(|| format!("{path}: decryption failed."))?;
        let contents = String::from_utf8_lossy(&data).trim_end_matches('\n').to_string();
        Ok((path, file, contents))
    }

    fn save(&self, file: &std::path::Path, contents: &str, message: &str, quiet: bool) -> Result<()> {
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)?;
        }
        let recipients = self.store.recipients_for(file)?;
        self.gpg
            .encrypt(contents.as_bytes(), &recipients, file)
            .context("OTP secret encryption aborted.")?;
        self.store.git_commit_with(file, message, quiet);
        Ok(())
    }

    fn clip(&self, text: &str, what: &str) -> Result<()> {
        let prev = clipboard::copy_to_clipboard(text)?;
        clipboard::spawn_clip_clear(&prev, self.clip_time)?;
        println!("Copied {what} to clipboard. Will clear in {} seconds.", self.clip_time);
        Ok(())
    }
}

/// Read a key URI (or a bare secret with `--secret`) from the terminal or stdin.
fn read_token(prompt: &str, input: &Input) -> Result<otp::OtpUri> {
    if !input.secret {
        let uri = read_line_or_prompt("otpauth:// URI", "URIs", prompt, input.echo)?;
        return otp::parse(&uri);
    }
    let issuer = input.issuer.as_deref().filter(|s| !s.is_empty());
    let account = input.account.as_deref().filter(|s| !s.is_empty());
    if issuer.is_none() && account.is_none() {
        bail!("Missing one of either '--issuer' or '--account'");
    }
    let secret = read_line_or_prompt("secret", "secrets", prompt, input.echo)?;
    otp::parse(&otp::secret_uri(&secret, issuer, account))
}

/// On a terminal: prompt (hidden and retyped unless `echo`). Otherwise read one line.
fn read_line_or_prompt(what: &str, plural: &str, prompt: &str, echo: bool) -> Result<String> {
    if !io::stdin().is_terminal() || echo {
        if io::stdin().is_terminal() {
            print!("Enter {what} for {prompt}: ");
            io::stdout().flush()?;
        }
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        return Ok(line.trim().to_string());
    }
    let first = rpassword::prompt_password(format!("Enter {what} for {prompt}: "))?;
    let again = rpassword::prompt_password(format!("Retype {what} for {prompt}: "))?;
    if first != again {
        bail!("the entered {plural} do not match.");
    }
    Ok(first.trim().to_string())
}

/// pass's `yesno`: auto-yes when stdin is not a terminal, exit 1 on anything but y.
fn yesno(question: &str) -> Result<()> {
    if !io::stdin().is_terminal() {
        return Ok(());
    }
    print!("{question} [y/N] ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if !answer.trim().eq_ignore_ascii_case("y") {
        std::process::exit(1);
    }
    Ok(())
}

/// A name derived from a URI label can hold characters Windows forbids in file names.
fn check_portable(path: &str) -> Result<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    if let Some(c) = path.chars().find(|c| r#"<>:"|?*"#.contains(*c) || c.is_control()) {
        bail!("{path}: '{c}' is not allowed in a Windows file name; give an explicit pass-name.");
    }
    Ok(())
}
