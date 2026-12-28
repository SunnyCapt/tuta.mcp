//! Recognising mail that gives access to an account: sign-in codes and links to
//! reset a password or confirm an address.
//!
//! This goes by typical words, so it misses some and catches some harmless mail.
//! All texts are in the form of [`super::text::searchable`].

use super::text::searchable;

/// Words for a password.
const PASSWORD: &[&str] = &[
    "password",
    "passwort",
    "kennwort",
    "mot de passe",
    "contraseña",
    "senha",
    "palavra-passe",
    "parola d'ordine",
    "hasło",
    // Russian and Ukrainian.
    "\u{43f}\u{430}\u{440}\u{43e}\u{43b}",
    // Chinese, Japanese and Korean.
    "\u{5bc6}\u{7801}",
    "\u{5bc6}\u{78bc}",
    "\u{30d1}\u{30b9}\u{30ef}\u{30fc}\u{30c9}",
    "\u{be44}\u{bbc0}\u{bc88}\u{d638}",
    "\u{c554}\u{d638}",
    // Arabic.
    "\u{643}\u{644}\u{645}\u{629} \u{627}\u{644}\u{645}\u{631}\u{648}\u{631}",
    "\u{643}\u{644}\u{645}\u{629} \u{627}\u{644}\u{633}\u{631}",
];
/// What is done to a password that is lost.
const RESET: &[&str] = &[
    "reset",
    "forgot",
    "recover",
    "temporary",
    "set your",
    "set a",
    "create",
    "change",
    "new ",
    "zurück",
    "vergessen",
    "neues",
    "ändern",
    "réinit",
    "oubli",
    "nouveau",
    "restablec",
    "olvid",
    "recuper",
    "cambi",
    "nueva",
    "redefin",
    "esquec",
    "nova ",
    "reimpost",
    "dimentic",
    // Russian and Ukrainian.
    "\u{441}\u{431}\u{440}\u{43e}\u{441}",
    "\u{432}\u{43e}\u{441}\u{441}\u{442}\u{430}\u{43d}\u{43e}\u{432}",
    "\u{437}\u{430}\u{431}\u{44b}\u{43b}",
    "\u{43d}\u{43e}\u{432}",
    "\u{438}\u{437}\u{43c}\u{435}\u{43d}",
    "\u{441}\u{43c}\u{435}\u{43d}",
    "\u{432}\u{440}\u{435}\u{43c}",
    "\u{441}\u{43a}\u{438}\u{434}",
    "\u{432}\u{456}\u{434}\u{43d}\u{43e}\u{432}",
    "\u{437}\u{43c}\u{456}\u{43d}",
    // Chinese, Japanese and Korean.
    "\u{91cd}\u{7f6e}",
    "\u{627e}\u{56de}",
    "\u{5fd8}\u{8bb0}",
    "\u{30ea}\u{30bb}\u{30c3}\u{30c8}",
    "\u{518d}\u{8a2d}\u{5b9a}",
    "\u{c7ac}\u{c124}\u{c815}",
    "\u{cd08}\u{ae30}\u{d654}",
    // Arabic.
    "\u{625}\u{639}\u{627}\u{62f}\u{629}",
    "\u{627}\u{633}\u{62a}\u{639}\u{627}\u{62f}\u{629}",
    "\u{62a}\u{639}\u{64a}\u{64a}\u{646}",
];
/// Words for a code.
const CODE: &[&str] = &[
    "code",
    "código",
    "codice",
    "codigo",
    "kod ",
    "kod:",
    // Russian and Ukrainian.
    "\u{43a}\u{43e}\u{434}",
    // Chinese, Japanese and Korean.
    "\u{9a8c}\u{8bc1}\u{7801}",
    "\u{9a57}\u{8b49}\u{78bc}",
    "\u{30b3}\u{30fc}\u{30c9}",
    "\u{cf54}\u{b4dc}",
    "\u{c778}\u{c99d}\u{bc88}\u{d638}",
    // Arabic.
    "\u{631}\u{645}\u{632}",
];
/// What a code can be for.
const ACCESS: &[&str] = &[
    "verif",
    "security",
    "confirm",
    "login",
    "log-in",
    "log in",
    "signin",
    "sign-in",
    "sign in",
    "access",
    "authent",
    "one-time",
    "single-use",
    "recovery",
    "backup",
    "two-factor",
    "sicherheit",
    "bestätig",
    "anmeld",
    "einmal",
    "sécurité",
    "connexion",
    "vérif",
    "seguridad",
    "acceso",
    "sicurezza",
    "accesso",
    "segurança",
    // Russian and Ukrainian.
    "\u{43f}\u{43e}\u{434}\u{442}\u{432}\u{435}\u{440}",
    "\u{431}\u{435}\u{437}\u{43e}\u{43f}\u{430}\u{441}\u{43d}",
    "\u{432}\u{445}\u{43e}\u{434}",
    "\u{432}\u{43e}\u{439}\u{442}\u{438}",
    "\u{434}\u{43e}\u{441}\u{442}\u{443}\u{43f}",
    "\u{43e}\u{434}\u{43d}\u{43e}\u{440}\u{430}\u{437}",
    "\u{43f}\u{440}\u{43e}\u{432}\u{435}\u{440}",
    "\u{43f}\u{456}\u{434}\u{442}\u{432}\u{435}\u{440}",
    "\u{432}\u{445}\u{456}\u{434}",
    "\u{440}\u{435}\u{437}\u{435}\u{440}\u{432}\u{43d}",
    // Chinese, Japanese and Korean.
    "\u{9a8c}\u{8bc1}",
    "\u{767b}\u{5f55}",
    "\u{767b}\u{5165}",
    "\u{5b89}\u{5168}",
    "\u{8a8d}\u{8a3c}",
    "\u{30ed}\u{30b0}\u{30a4}\u{30f3}",
    "\u{78ba}\u{8a8d}",
    "\u{c778}\u{c99d}",
    "\u{b85c}\u{adf8}\u{c778}",
    // Arabic.
    "\u{62a}\u{62d}\u{642}\u{642}",
    "\u{627}\u{644}\u{62a}\u{62d}\u{642}\u{642}",
    "\u{62a}\u{633}\u{62c}\u{64a}\u{644}",
    "\u{627}\u{644}\u{62f}\u{62e}\u{648}\u{644}",
    "\u{62f}\u{62e}\u{648}\u{644}",
];
/// What a link can ask for.
const CONFIRM: &[&str] = &[
    "verify",
    "confirm",
    "activate",
    "bestätig",
    "aktivier",
    "vérifi",
    "verific",
    "activa",
    "ativar",
    // Russian and Ukrainian.
    "\u{43f}\u{43e}\u{434}\u{442}\u{432}\u{435}\u{440}",
    "\u{430}\u{43a}\u{442}\u{438}\u{432}",
    "\u{43f}\u{456}\u{434}\u{442}\u{432}\u{435}\u{440}",
];
/// What can be confirmed.
const ACCOUNT: &[&str] = &[
    "email",
    "e-mail",
    "account",
    "konto",
    "compte",
    "cuenta",
    "conta ",
    "indirizzo",
    "registration",
    // Russian and Ukrainian.
    "\u{43f}\u{43e}\u{447}\u{442}",
    "\u{430}\u{43a}\u{43a}\u{430}\u{443}\u{43d}\u{442}",
    "\u{443}\u{447}\u{435}\u{442}\u{43d}",
    "\u{443}\u{447}\u{451}\u{442}\u{43d}",
    "\u{430}\u{434}\u{440}\u{435}\u{441}",
    "\u{440}\u{435}\u{433}\u{438}\u{441}\u{442}\u{440}\u{430}\u{446}",
    "\u{43f}\u{43e}\u{448}\u{442}",
    "\u{43e}\u{431}\u{43b}\u{456}\u{43a}\u{43e}\u{432}",
];
/// Words for signing in.
const SIGN_IN: &[&str] = &[
    "sign in",
    "sign-in",
    "signin",
    "log in",
    "log-in",
    "login",
    "magic",
    "anmeld",
    "connexion",
    "iniciar sesión",
    "accedi",
    "entrar",
    // Russian and Ukrainian.
    "\u{432}\u{43e}\u{439}\u{442}\u{438}",
    "\u{432}\u{445}\u{43e}\u{434}",
    "\u{443}\u{432}\u{456}\u{439}\u{442}\u{438}",
];
/// Words for a link.
const LINK: &[&str] = &[
    "link",
    "button",
    "click",
    "lien",
    "enlace",
    "schaltfläche",
    // Russian and Ukrainian.
    "\u{441}\u{441}\u{44b}\u{43b}\u{43a}",
    "\u{43a}\u{43d}\u{43e}\u{43f}\u{43a}",
    "\u{43d}\u{430}\u{436}\u{43c}",
    "\u{43f}\u{43e}\u{441}\u{438}\u{43b}\u{430}\u{43d}\u{43d}",
];
/// Parts of addresses that change or open an account.
const URL_WORDS: &[&str] = &[
    "reset", "recover", "password", "passwd", "verif", "confirm", "activat", "magic", "otp",
    "signin", "sign-in", "sign_in", "login", "oauth", "unlock", "2fa", "mfa",
];
/// Short words that only count on their own.
const SHORT_CODE_WORDS: &[&str] = &["pin", "otp", "tan", "kod", "passcode"];

/// Whether a mail seems to contain a sign-in code, or a link that gives access to
/// an account. `words` are its text and the addresses of its links.
pub(super) fn gives_access(subject: &str, words: &str) -> bool {
    let text = searchable(&format!("{subject} \n {words}"));
    let has_token_link = || text.split(' ').any(is_token_link);
    near(&text, PASSWORD, RESET, 40)
        || near(&text, ACCESS, CODE, 20)
        || text.split(' ').any(opens_account)
        || has_code(&text)
        || ((near(&text, CONFIRM, ACCOUNT, 40) || near(&text, SIGN_IN, LINK, 40))
            && has_token_link())
}

/// Whether something that looks like a code is near a word for one.
pub(super) fn has_code(text: &str) -> bool {
    /// In words: between "code" and the code itself.
    const REACH: usize = 14;
    // Fold non-ASCII decimal digits (Arabic-Indic and fullwidth) to ASCII, so a
    // code written in local digits is still recognised.
    let text: String = searchable(text).chars().map(fold_digit).collect();
    let words: Vec<&str> = text
        .split(' ')
        .map(|word| word.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|word| !word.is_empty())
        .collect();
    // The position after the last word for a code, and of the last code.
    let (mut named, mut found) = (None, None);
    for (position, word) in words.iter().enumerate() {
        let is_name = SHORT_CODE_WORDS.contains(word)
            || !word.contains("://")
                && (CODE.iter().chain(PASSWORD)).any(|name| word.contains(name.trim_end()));
        if is_name {
            named = Some(position);
        }
        // Such as "code:1234".
        let last = word.rsplit([':', '=']).next().unwrap_or(word);
        if is_code(last) || is_spaced_code(&words[position..]) {
            found = Some(position);
        }
        if let (Some(named), Some(found)) = (named, found)
            && usize::abs_diff(named, found) <= REACH
        {
            return true;
        }
    }
    false
}

/// A decimal digit folded to ASCII `0`-`9`: Arabic-Indic, Extended Arabic-Indic
/// and fullwidth digits become their ASCII form; every other character is left as
/// is.
fn fold_digit(c: char) -> char {
    let base: u32 = match c {
        '\u{660}'..='\u{669}' => 0x660,
        '\u{6F0}'..='\u{6F9}' => 0x6F0,
        '\u{FF10}'..='\u{FF19}' => 0xFF10,
        _ => return c,
    };
    char::from_digit(c as u32 - base, 10).unwrap_or(c)
}

fn is_code(word: &str) -> bool {
    let plain: String = word.chars().filter(|c| *c != '-').collect();
    let digits = plain.chars().filter(char::is_ascii_digit).count();
    if digits == plain.len() {
        let is_year = plain.len() == 4 && (plain.starts_with("19") || plain.starts_with("20"));
        return (4..=10).contains(&digits) && !is_year;
    }
    digits > 0
        && (5..=12).contains(&plain.len())
        && plain.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Whether `words` begin with a code in groups, such as "123 456" or "1 2 3 4".
fn is_spaced_code(words: &[&str]) -> bool {
    let groups = words
        .iter()
        .take(11)
        .take_while(|word| word.len() <= 4 && word.bytes().all(|c| c.is_ascii_digit()));
    let (count, digits) = groups.fold((0, 0), |(count, digits), word| {
        (count + 1, digits + word.len())
    });
    count > 1 && (4..=10).contains(&digits)
}

fn is_token_link(word: &str) -> bool {
    word.contains("://") && has_token(word)
}

fn opens_account(word: &str) -> bool {
    is_token_link(word) && URL_WORDS.iter().any(|part| word.contains(part))
}

/// Whether an address has a part that nobody could guess.
fn has_token(address: &str) -> bool {
    address
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|part| part.len() >= 16 && part.bytes().any(|c| c.is_ascii_digit()))
}

/// Whether one of `first` and one of `second` are at most `reach` bytes apart.
fn near(text: &str, first: &[&str], second: &[&str], reach: usize) -> bool {
    first.iter().any(|word| {
        text.match_indices(word).any(|(position, _)| {
            let mut start = position.saturating_sub(reach);
            while !text.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = (position + word.len() + reach).min(text.len());
            while !text.is_char_boundary(end) {
                end += 1;
            }
            let around = &text[start..end];
            second.iter().any(|word| around.contains(word))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_that_gives_access_is_recognised() {
        for (subject, words) in [
            ("Your verification code", ""),
            ("123456 is your Example code", ""),
            ("Example", "Use code 123 456 to continue"),
            ("Example", "Your PIN: 4821"),
            ("Example", "Enter this code: 1 2 3 4 5 6"),
            ("Example", "The code you asked for is G-482913."),
            ("Reset your password", ""),
            (
                "Example",
                "Did you forget something? We got a request to reset the password.",
            ),
            ("Example", "Your temporary password is below"),
            ("Passwort zurücksetzen", ""),
            ("Ihr Bestätigungscode", ""),
            ("Réinitialisation de votre mot de passe", ""),
            ("Restablece tu contraseña", ""),
            // "Confirmation code", "password recovery" and "your code: 4821".
            (
                "\u{41a}\u{43e}\u{434} \u{43f}\u{43e}\u{434}\u{442}\u{432}\u{435}\u{440}\u{436}\u{434}\u{435}\u{43d}\u{438}\u{44f}",
                "",
            ),
            (
                "\u{412}\u{43e}\u{441}\u{441}\u{442}\u{430}\u{43d}\u{43e}\u{432}\u{43b}\u{435}\u{43d}\u{438}\u{435} \u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44f}",
                "",
            ),
            (
                "Example",
                "\u{412}\u{430}\u{448} \u{43a}\u{43e}\u{434}: 4821",
            ),
            (
                "Welcome",
                "Please confirm your email address https://t.example/c/9f8e7d6c5b4a39281706",
            ),
            (
                "Hello",
                "Click the link to sign in https://t.example/c/9f8e7d6c5b4a39281706",
            ),
            (
                "Hello",
                "Continue https://a.example/reset?token=9f8e7d6c5b4a39281706",
            ),
            // Chinese "verification code" subject, "your login code is 902137".
            (
                "\u{9a8c}\u{8bc1}\u{7801}",
                "\u{60a8}\u{7684}\u{767b}\u{5f55}\u{9a8c}\u{8bc1}\u{7801}\u{662f} 902137",
            ),
            // Japanese "authentication code", "the login code is 123456".
            (
                "\u{8a8d}\u{8a3c}\u{30b3}\u{30fc}\u{30c9}",
                "\u{30ed}\u{30b0}\u{30a4}\u{30f3}\u{30b3}\u{30fc}\u{30c9}\u{306f} 123456 \u{3067}\u{3059}",
            ),
            // Korean "authentication number", "login auth number is 123456".
            (
                "\u{c778}\u{c99d}\u{bc88}\u{d638}",
                "\u{b85c}\u{adf8}\u{c778} \u{c778}\u{c99d}\u{bc88}\u{d638}\u{b294} 123456",
            ),
            // Arabic "verification code", "your login code is 902137".
            (
                "\u{631}\u{645}\u{632} \u{627}\u{644}\u{62a}\u{62d}\u{642}\u{642}",
                "\u{631}\u{645}\u{632} \u{62a}\u{633}\u{62c}\u{64a}\u{644} \u{627}\u{644}\u{62f}\u{62e}\u{648}\u{644} \u{647}\u{648} 902137",
            ),
            // Arabic code written in Arabic-Indic digits: "code: ٩٠٢١٣٧".
            (
                "\u{631}\u{645}\u{632}",
                "\u{631}\u{645}\u{632}: \u{669}\u{660}\u{662}\u{661}\u{663}\u{667}",
            ),
            // Chinese "reset your password".
            ("\u{5bc6}\u{7801}\u{91cd}\u{7f6e}", ""),
        ] {
            assert!(gives_access(subject, words), "{subject}: {words}");
        }
    }

    #[test]
    fn ordinary_mail_is_not() {
        for (subject, words) in [
            (
                "Lunch on Friday?",
                "Pizza at noon, table for 4, call 555 1234.",
            ),
            ("Invoice 2026-0042", "Total: 1250 EUR, due 2026-02-14"),
            (
                "Your order 1234567 has shipped",
                "Track it: https://a.example/t/9f8e7d6c5b4a39281706",
            ),
            ("Code review", "Please look at my changes until 2026"),
            (
                "Newsletter",
                "Read more https://n.example/u/9f8e7d6c5b4a39281706 or unsubscribe",
            ),
            ("Meeting", "Can you confirm the date?"),
            // Chinese "your order 1234567 has shipped", "phone 13800138000": an
            // order and a phone number, no code word, must not be flagged.
            (
                "\u{60a8}\u{7684}\u{8ba2}\u{5355} 1234567 \u{5df2}\u{53d1}\u{8d27}",
                "\u{7535}\u{8bdd} 13800138000",
            ),
        ] {
            assert!(!gives_access(subject, words), "{subject}: {words}");
        }
    }

    #[test]
    fn long_text_is_checked_quickly() {
        let began = std::time::Instant::now();
        assert!(!gives_access("", &"code é ".repeat(60_000)));
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
    }
}
