// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use truenas_jsonrpc::{Answer, Caller, Outcome, parse_answer};

use crate::socket;

const WAIT: Duration = Duration::from_secs(30);

pub fn reload(run_dir: &Path) -> Result<(), String> {
    asked(&socket::control(run_dir), WAIT)
}

fn asked(control: &Path, wait: Duration) -> Result<(), String> {
    let at = |why: &str| socket::at(control, why);
    let request = Caller::new().request::<()>("config.reload", None);
    let (_, request) = request.map_err(|err| err.to_string())?;
    let mut answer = Vec::new();
    UnixStream::connect(control)
        .and_then(|mut stream| {
            stream.set_read_timeout(Some(wait))?;
            stream.set_write_timeout(Some(wait))?;
            stream.write_all(&request)?;
            BufReader::new(stream).read_until(b'\n', &mut answer)
        })
        .map_err(|err| match err.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => at("the daemon has not answered in time"),
            _ => at(&err.to_string()),
        })?;
    if answer.is_empty() {
        return Err(at(
            "the daemon closed the connection unanswered, and its log gives the reason",
        ));
    }
    let Answer::Single(reply) = parse_answer(&answer) else {
        return Err(at("the daemon's answer is no response"));
    };
    match reply.outcome() {
        Outcome::Result(_) => Ok(()),
        Outcome::Failure(error) => {
            let reason = error.data().and_then(|data| data.as_str());
            Err(reason.unwrap_or(error.message()).to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::thread;

    use super::*;

    const ASKED: &[u8] = br#"{"jsonrpc":"2.0","method":"config.reload","id":1}"#;

    fn answered(answer: Option<&'static str>) -> Result<(), String> {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control");
        let at = format!("{}: ", control.display());
        let listener = UnixListener::bind(&control).unwrap();
        let daemon = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = vec![0; ASKED.len()];
            stream.read_exact(&mut request).unwrap();
            if let Some(answer) = answer {
                stream.write_all(answer.as_bytes()).unwrap();
            }
            request
        });
        let outcome = asked(&control, WAIT);
        assert_eq!(daemon.join().unwrap(), ASKED);
        outcome.map_err(|why| why.replace(&at, "the control socket: "))
    }

    /// JSON-RPC 2.0 §4: a request names its version, its method and an id, and may leave out `params`.
    /// §5: a response holds `result` on success and `error` otherwise.
    #[test]
    fn a_result_is_a_reload() {
        assert_eq!(
            answered(Some("{\"jsonrpc\":\"2.0\",\"result\":null,\"id\":1}\n")),
            Ok(())
        );
    }

    /// JSON-RPC 2.0 §5.1: an error has a `code`, a `message` and what the server adds as `data`.
    #[test]
    fn an_error_gives_its_reason() {
        let failed = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32000,\"message\":\"What was asked for \
                      failed\",\"data\":\"/etc/truenas_dsd.conf: no such file\"},\"id\":1}\n";
        assert_eq!(
            answered(Some(failed)),
            Err("/etc/truenas_dsd.conf: no such file".to_owned())
        );
        let stopping = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"The daemon is \
                        stopping\"},\"id\":1}\n";
        assert_eq!(answered(Some(stopping)), Err("The daemon is stopping".to_owned()));
    }

    #[test]
    fn what_is_no_answer() {
        let unanswered = "the control socket: the daemon closed the connection unanswered, and its log \
                          gives the reason";
        assert_eq!(answered(None), Err(unanswered.to_owned()));
        let no_response = "the control socket: the daemon's answer is no response";
        for answer in ["{\"jsonrpc\":\"2.0\",\"id\":1}\n", "[]\n", "reloaded\n"] {
            assert_eq!(answered(Some(answer)), Err(no_response.to_owned()), "{answer}");
        }
    }

    #[test]
    fn a_daemon_that_is_silent_or_gone() {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("private").join("control");
        let gone = format!("{}: No such file or directory (os error 2)", control.display());
        assert_eq!(reload(dir.path()), Err(gone));
        std::fs::create_dir(dir.path().join("private")).unwrap();
        let _listener = UnixListener::bind(&control).unwrap();
        let silent = format!("{}: the daemon has not answered in time", control.display());
        assert_eq!(asked(&control, Duration::from_millis(50)), Err(silent));
    }
}
