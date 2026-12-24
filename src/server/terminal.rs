//! Asking for approval in the terminal where the server runs.
//!
//! Over HTTP the client cannot be trusted to ask: whoever holds the token, such
//! as an assistant with a shell, could answer its own question. This terminal
//! is out of its reach.

use std::{
    io::{BufRead, Write},
    time::Duration,
};

use async_trait::async_trait;
use tokio::sync::{Mutex, mpsc};

/// Someone other than the MCP client who can approve an action.
#[async_trait]
pub trait Approver: Send + Sync {
    /// Whether the user approves `question`. Anything unclear is a "no".
    async fn approve(&self, question: &str) -> bool;
}

const ANSWER_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Asks on standard error and reads the answers from standard input.
pub struct Terminal(Mutex<Io>);

struct Io {
    answers: mpsc::UnboundedReceiver<String>,
    output: Box<dyn Write + Send>,
}

impl Terminal {
    /// Takes over standard input for the rest of the program.
    #[must_use]
    pub fn new() -> Self {
        let (sender, answers) = mpsc::unbounded_channel();
        // A thread, because a blocked read cannot be cancelled.
        std::thread::spawn(move || {
            let mut input = std::io::stdin().lock();
            let mut line = Vec::new();
            while input
                .read_until(b'\n', &mut line)
                .is_ok_and(|read| read > 0)
            {
                // Bytes that are no text only make a wrong answer.
                let text = String::from_utf8_lossy(&line).into_owned();
                if sender.send(text).is_err() {
                    break;
                }
                line.clear();
            }
        });
        Self::with(answers, Box::new(std::io::stderr()))
    }

    fn with(answers: mpsc::UnboundedReceiver<String>, output: Box<dyn Write + Send>) -> Self {
        Self(Mutex::new(Io { answers, output }))
    }
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Approver for Terminal {
    async fn approve(&self, question: &str) -> bool {
        // One question at a time; the others wait for their turn.
        let mut io = self.0.lock().await;
        // A code, so that a late answer to one question cannot approve the next.
        let Ok(random) = getrandom::u32() else {
            return false;
        };
        let code = format!("{:03}", random % 1000);
        while io.answers.try_recv().is_ok() {}
        let asked = write!(
            io.output,
            "\x07\n{0}\n{question}\n{0}\nType {code} to approve, or press Enter to refuse: ",
            "=".repeat(60)
        );
        if asked.and_then(|()| io.output.flush()).is_err() {
            return false;
        }
        let answer = tokio::time::timeout(ANSWER_TIMEOUT, io.answers.recv()).await;
        let approved = matches!(&answer, Ok(Some(line)) if line.trim() == code);
        let result = match (approved, answer) {
            (true, _) => "Approved.",
            (false, Ok(_)) => "Refused.",
            (false, Err(_)) => "\nNo answer, so refused.",
        };
        let _ = writeln!(io.output, "{result}");
        approved
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as SyncMutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Screen(Arc<SyncMutex<Vec<u8>>>);

    impl Write for Screen {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Screen {
        /// Wait for a question to show up, and return its code.
        async fn code(&self) -> String {
            loop {
                let text = String::from_utf8(self.0.lock().expect("lock").clone()).expect("text");
                if let Some((_, rest)) = text.rsplit_once("Type ") {
                    return rest[..3].to_owned();
                }
                tokio::task::yield_now().await;
            }
        }
    }

    fn terminal() -> (Arc<Terminal>, mpsc::UnboundedSender<String>, Screen) {
        let (sender, answers) = mpsc::unbounded_channel();
        let screen = Screen::default();
        let terminal = Terminal::with(answers, Box::new(screen.clone()));
        (Arc::new(terminal), sender, screen)
    }

    async fn answer_with(reply: impl Fn(&str) -> String) -> bool {
        let (terminal, sender, screen) = terminal();
        let asking = tokio::spawn(async move { terminal.approve("Send?").await });
        let code = screen.code().await;
        sender.send(reply(&code)).expect("sent");
        asking.await.expect("answered")
    }

    #[tokio::test]
    async fn only_the_code_approves() {
        assert!(answer_with(|code| format!(" {code}\r")).await);
        assert!(!answer_with(|_| String::new()).await);
        assert!(!answer_with(|_| "y".to_owned()).await);
        assert!(!answer_with(|code| format!("{code}0")).await);
    }

    #[tokio::test(start_paused = true)]
    async fn silence_and_a_closed_terminal_refuse() {
        let (terminal, sender, _) = terminal();
        // Typed before the question: does not count.
        for code in 0..1000 {
            sender.send(format!("{code:03}")).expect("sent");
        }
        assert!(!terminal.approve("Send?").await);
        drop(sender);
        assert!(!terminal.approve("Send?").await);
    }
}
