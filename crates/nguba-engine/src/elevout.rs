//! Sortie des outils lancés en administrateur par l'interface (constat CD-04).
//!
//! Avant : l'interface lançait `cmd.exe /c "outil" … > %TEMP%\fichier`. La
//! fenêtre UAC affichait « Processeur de commandes Windows », et le processus
//! administrateur écrivait dans un fichier au nom prévisible d'un dossier
//! contrôlé par l'utilisateur (un lien posé à l'avance pouvait rediriger cette
//! écriture).
//!
//! Maintenant : l'interface lance l'outil lui-même et lui passe
//! `--sortie-tube \\.\pipe\nguba-ui-…`, un canal nommé qu'elle a créé. L'outil
//! y envoie sa sortie : aucun fichier n'est écrit.

use std::ffi::OsString;

pub const FLAG: &str = "--sortie-tube";
pub const PREFIX: &str = r"\\.\pipe\nguba-ui-";

/// Nom de canal accepté : préfixe fixe puis chiffres et tirets seulement
/// (impossible de viser un fichier ou un autre objet).
pub fn valid_pipe_name(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .is_some_and(|rest| !rest.is_empty() && rest.len() <= 64 && rest.chars().all(|c| c.is_ascii_digit() || c == '-'))
}

/// Retire `--sortie-tube <nom>` des arguments et renvoie le nom, s'il est valide.
/// Un nom invalide est retiré aussi et ignoré.
pub fn split_args(args: Vec<OsString>) -> (Vec<OsString>, Option<String>) {
    let mut out = Vec::with_capacity(args.len());
    let mut pipe = None;
    let mut it = args.into_iter().enumerate();
    while let Some((i, a)) = it.next() {
        if i > 0 && a == FLAG {
            if let Some((_, n)) = it.next() {
                let n = n.to_string_lossy().into_owned();
                if valid_pipe_name(&n) {
                    pipe = Some(n);
                }
            }
            continue;
        }
        out.push(a);
    }
    (out, pipe)
}

/// Arguments du programme, après redirection éventuelle de la sortie vers le
/// canal de l'interface. À appeler au tout début de `main`.
pub fn args() -> Vec<OsString> {
    let (args, pipe) = split_args(std::env::args_os().collect());
    if let Some(p) = pipe {
        redirect(&p);
    }
    args
}

#[cfg(windows)]
fn redirect(name: &str) {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    let Ok(f) = std::fs::OpenOptions::new().write(true).open(name) else { return };
    let h = f.into_raw_handle();
    // SAFETY: handle valide, volontairement jamais fermé (vit jusqu'à la fin du processus).
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, h as _);
        SetStdHandle(STD_ERROR_HANDLE, h as _);
    }
}

#[cfg(not(windows))]
fn redirect(_name: &str) {}

/// Met un argument entre guillemets selon les règles de `CommandLineToArgvW`
/// (celles qu'utilise Rust pour relire la ligne de commande) : le programme
/// reçoit exactement `a`, quels que soient les guillemets, espaces ou barres
/// obliques inverses qu'il contient.
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '\n', '\x0b', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut bs = 0usize;
    for c in a.chars() {
        match c {
            '\\' => bs += 1,
            '"' => {
                out.push_str(&"\\".repeat(bs * 2 + 1));
                out.push('"');
                bs = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(bs));
                bs = 0;
                out.push(c);
            }
        }
    }
    out.push_str(&"\\".repeat(bs * 2));
    out.push('"');
    out
}

/// Lecture d'une ligne de commande selon les règles Microsoft (arguments après
/// le nom du programme). Sert aux tests de `quote_arg`.
pub fn parse_cmdline(s: &str) -> Vec<String> {
    let c: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    loop {
        while i < c.len() && (c[i] == ' ' || c[i] == '\t') {
            i += 1;
        }
        if i >= c.len() {
            break;
        }
        let mut arg = String::new();
        let mut inq = false;
        while i < c.len() {
            if !inq && (c[i] == ' ' || c[i] == '\t') {
                break;
            }
            let mut n = 0;
            while i < c.len() && c[i] == '\\' {
                n += 1;
                i += 1;
            }
            if i < c.len() && c[i] == '"' {
                arg.push_str(&"\\".repeat(n / 2));
                if n % 2 == 1 {
                    arg.push('"');
                    i += 1;
                } else if inq && i + 1 < c.len() && c[i + 1] == '"' {
                    arg.push('"');
                    i += 2;
                } else {
                    inq = !inq;
                    i += 1;
                }
            } else {
                arg.push_str(&"\\".repeat(n));
                if i < c.len() && !(!inq && (c[i] == ' ' || c[i] == '\t')) {
                    arg.push(c[i]);
                    i += 1;
                }
            }
        }
        out.push(arg);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_names() {
        assert!(valid_pipe_name(r"\\.\pipe\nguba-ui-1234-99887766"));
        assert!(!valid_pipe_name(r"\\.\pipe\nguba-ui-"));
        assert!(!valid_pipe_name(r"C:\Windows\System32\drivers\etc\hosts"));
        assert!(!valid_pipe_name(r"\\.\pipe\nguba-ui-1\..\..\C:\x"));
        assert!(!valid_pipe_name(r"\\attaquant\pipe\nguba-ui-1"));
        let (a, p) = split_args(vec!["nguba.exe".into(), "update".into(), FLAG.into(), r"\\.\pipe\nguba-ui-1-2".into()]);
        assert_eq!(a, vec![OsString::from("nguba.exe"), "update".into()]);
        assert_eq!(p.as_deref(), Some(r"\\.\pipe\nguba-ui-1-2"));
        let (a, p) = split_args(vec!["nguba.exe".into(), FLAG.into(), r"C:\x.txt".into(), "update".into()]);
        assert_eq!(a, vec![OsString::from("nguba.exe"), "update".into()]);
        assert!(p.is_none());
    }

    /// Attaque : une valeur choisie par l'attaquant (chemin, nom de programme,
    /// bannière réseau…) ne doit jamais devenir plusieurs arguments.
    #[test]
    fn quoting_round_trips_hostile_values() {
        let hostile = [
            "",
            "simple",
            "avec espace",
            r"C:\Program Files\x\",
            r"fin\\",
            r#"a"b"#,
            r#"\""#,
            r#"" --apply "#,
            r#"x\" --dest C:\Windows\System32 \"y"#,
            "& calc.exe",
            "%COMSPEC%",
            "^&|<>",
            "tab\tvaleur",
            r"\\serveur\partage\a b\",
            "\"\"\"",
            "é è ç 中文",
        ];
        for h in hostile {
            let line = ["protect".to_string(), quote_arg(h), "--version".into(), quote_arg("2")].join(" ");
            assert_eq!(parse_cmdline(&line), vec!["protect".to_string(), h.to_string(), "--version".into(), "2".into()], "valeur {h:?} -> {line}");
        }
    }

    #[test]
    fn quoting_round_trips_random_values() {
        // Générateur simple et reproductible.
        let alphabet: Vec<char> = "ab \\\"\t-%^&|<>".chars().collect();
        let mut x: u64 = 0x9E3779B97F4A7C15;
        for _ in 0..20000 {
            let len = (x % 9) as usize;
            let mut s = String::new();
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                s.push(alphabet[(x % alphabet.len() as u64) as usize]);
            }
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let line = format!("{} {}", quote_arg(&s), quote_arg("fin"));
            assert_eq!(parse_cmdline(&line), vec![s.clone(), "fin".into()], "{s:?} -> {line}");
        }
    }

    /// Preuve de la faille de l'ancienne méthode (`"\"{valeur}\""` + refus de
    /// `"`, `%`, `^`) : une barre oblique inverse finale fusionne la valeur avec
    /// les arguments suivants, et une valeur commençant par `-` devient une option.
    #[test]
    fn old_quoting_was_injectable() {
        let old = |s: &str| format!("\"{s}\"");
        let line = format!("protect vault-restore {} --version 2 {}", old(r"C:\Users\x\Documents\"), old("C:\\autre"));
        assert_ne!(parse_cmdline(&line)[2], r"C:\Users\x\Documents\", "l'ancienne méthode coupait mal les arguments");
        assert_eq!(parse_cmdline(&format!("firewall block {}", old("--apply")))[2], "--apply");
    }
}
