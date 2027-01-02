//! Bodies of requests and responses, passed on while they arrive, so a
//! transfer of any size only ever takes a few kilobytes here.
//!
//! [`send_to_server`] refuses secrets that the server must not get, and
//! [`send_to_guest`] masks the ones that the guest must not get. A secret can
//! arrive in two pieces, so both hold back the last bytes until it's clear
//! that they aren't the start of one.

use std::io::{self, BufRead, ErrorKind, Read, Write};

use crate::http::Framing;
use crate::secret::{self, SecretBinding};

/// The longest line between two chunks: a chunk's size with its extensions,
/// or a trailer field. They're ignored apart from the size, so this only
/// has to be more than real clients send.
const MAX_LINE: u64 = 8 * 1024;

/// How much of a body is read at once.
const PIECE: usize = 16 * 1024;

/// Reads a body and stops where it ends, whatever follows after it.
///
/// It decodes chunks and drops the trailer fields after the last one. A body
/// that breaks off early is an [`ErrorKind::UnexpectedEof`], and chunks that
/// can't be read are an [`ErrorKind::InvalidData`].
pub struct BodyReader<R> {
    source: R,
    framing: Framing,
    /// How much of the body is left, or of the current chunk. It doesn't
    /// count with [`Framing::UntilClose`].
    left: u64,
    /// Whether another chunk follows.
    more_chunks: bool,
    /// Whether the line break after the current chunk is still to come.
    in_chunk: bool,
}

impl<R: BufRead> BodyReader<R> {
    /// The body at the start of `source`.
    pub const fn new(source: R, framing: Framing) -> Self {
        let left = match framing {
            Framing::Length(length) => length,
            Framing::Chunked | Framing::UntilClose => 0,
        };
        Self {
            source,
            framing,
            left,
            more_chunks: matches!(framing, Framing::Chunked),
            in_chunk: false,
        }
    }

    /// Read the size of the next chunk. The one with size zero is the last,
    /// and the trailer fields after it are dropped.
    fn next_chunk(&mut self) -> io::Result<()> {
        if self.in_chunk && self.line()? != b"\r\n" {
            return Err(invalid("a chunk is longer than its size"));
        }
        let line = self.line()?;
        // `parse_chunk_size` takes an empty line for a zero.
        if !line.first().is_some_and(u8::is_ascii_hexdigit) {
            return Err(invalid("a chunk has no size"));
        }
        let Ok(httparse::Status::Complete((_, size))) = httparse::parse_chunk_size(&line) else {
            return Err(invalid("a chunk has an invalid size"));
        };
        self.left = size;
        self.in_chunk = size > 0;
        if size == 0 {
            while self.line()? != b"\r\n" {}
            self.more_chunks = false;
        }
        Ok(())
    }

    /// One line with its line break.
    fn line(&mut self) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        self.source
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)?;
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
        if line.ends_with(b"\n") || line.len() as u64 == MAX_LINE {
            return Err(invalid("a line between chunks is invalid"));
        }
        Err(ErrorKind::UnexpectedEof.into())
    }
}

impl<R: BufRead> Read for BodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.framing == Framing::UntilClose {
            return self.source.read(buf);
        }
        if self.left == 0 && self.more_chunks {
            self.next_chunk()?;
        }
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }

        let n = self.source.by_ref().take(self.left).read(buf)?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

/// Writes a body with the framing that its headers announced. Every write is
/// a chunk of its own if the body is chunked.
struct BodyWriter<W> {
    target: W,
    framing: Framing,
}

impl<W: Write> BodyWriter<W> {
    fn write_piece(&mut self, piece: &[u8]) -> io::Result<()> {
        if self.framing != Framing::Chunked {
            return self.target.write_all(piece);
        }
        // An empty chunk would end the body.
        if piece.is_empty() {
            return Ok(());
        }
        let mut chunk = format!("{:x}\r\n", piece.len()).into_bytes();
        chunk.extend_from_slice(piece);
        chunk.extend_from_slice(b"\r\n");
        self.target.write_all(&chunk)
    }

    /// End the body. Without this, a chunked body counts as broken off.
    fn finish(&mut self) -> io::Result<()> {
        if self.framing == Framing::Chunked {
            self.target.write_all(b"0\r\n\r\n")?;
        }
        self.target.flush()
    }
}

/// How many bytes to hold back when none of `secrets` may get through: one
/// less than the longest has.
fn hold_back(secrets: &[&SecretBinding]) -> usize {
    let longest = secrets.iter().map(|secret| secret.real_value().len()).max();
    longest.unwrap_or(0).saturating_sub(1)
}

/// Why a body didn't get to the server as a whole.
#[derive(Debug)]
pub enum SendError {
    /// It couldn't be read from the guest.
    Guest(io::Error),
    /// The server took no more of it. It may have answered already.
    Server(io::Error),
    /// It has the real value of a secret that isn't bound to the server.
    MisdirectedSecret,
}

/// Send the body of a request on to `server`, which has its headers already.
///
/// # Errors
///
/// Returns why the body didn't arrive as a whole. The server can tell that
/// it's incomplete.
pub fn send_to_server(
    mut body: BodyReader<impl BufRead>,
    server: &mut impl Write,
    hostname: &str,
    secrets: &[SecretBinding],
) -> Result<(), SendError> {
    let forbidden: Vec<&SecretBinding> = secrets
        .iter()
        .filter(|secret| !secret.is_bound_to(hostname))
        .collect();
    let hold_back = hold_back(&forbidden);
    let mut server = BodyWriter {
        target: server,
        framing: body.framing,
    };
    let mut waiting = Vec::new();
    let mut buf = vec![0u8; PIECE];

    loop {
        let n = body.read(&mut buf).map_err(SendError::Guest)?;
        if n == 0 {
            break;
        }
        waiting.extend_from_slice(&buf[..n]);
        for secret in &forbidden {
            if secret::contains(&waiting, secret.real_value().as_bytes()) {
                return Err(SendError::MisdirectedSecret);
            }
        }
        let ready = waiting.len().saturating_sub(hold_back);
        server
            .write_piece(&waiting[..ready])
            .map_err(SendError::Server)?;
        waiting.drain(..ready);
    }

    server.write_piece(&waiting).map_err(SendError::Server)?;
    server.finish().map_err(SendError::Server)
}

/// Send the body of a response on to `guest`, which has its headers already,
/// with the secrets of `hostname` masked.
///
/// # Errors
///
/// Returns the error of the side that broke off. If that's the server, the
/// guest has everything up to there.
pub fn send_to_guest(
    mut body: BodyReader<impl BufRead>,
    guest: &mut impl Write,
    hostname: &str,
    secrets: &[SecretBinding],
) -> io::Result<()> {
    let bound: Vec<&SecretBinding> = secrets
        .iter()
        .filter(|secret| secret.is_bound_to(hostname))
        .collect();
    let hold_back = hold_back(&bound);
    let mut guest = BodyWriter {
        target: guest,
        framing: body.framing,
    };
    // Not wrapped in Zeroizing: the other response buffers aren't zeroized
    // either. Scrubbing is a safety net; primary defense is host allowlisting.
    let mut waiting = Vec::new();
    let mut buf = vec![0u8; PIECE];

    let end = loop {
        match body.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => waiting.extend_from_slice(&buf[..n]),
            Err(e) => break Err(e),
        }
        let (masked, count) = secret::mask(&waiting, hostname, secrets);
        if count > 0 {
            log::info!("BODY SCRUBBED: {count} value(s)");
        }
        waiting = masked;
        let ready = waiting.len().saturating_sub(hold_back);
        guest.write_piece(&waiting[..ready])?;
        waiting.drain(..ready);
    };

    guest.write_piece(&waiting)?;
    if end.is_err() {
        guest.target.flush()?;
        return end;
    }
    guest.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(source: &[u8], framing: Framing) -> Result<String, ErrorKind> {
        // A tiny buffer, so reads end in the middle of chunks and lines.
        let source = io::BufReader::with_capacity(3, source);
        io::read_to_string(BodyReader::new(source, framing)).map_err(|e| e.kind())
    }

    #[test]
    fn a_body_ends_at_its_length() {
        assert_eq!(read(b"hello", Framing::Length(5)), Ok("hello".into()));
        assert_eq!(read(b"helloGET /", Framing::Length(5)), Ok("hello".into()));
        assert_eq!(read(b"GET /", Framing::Length(0)), Ok(String::new()));
        assert_eq!(read(b"hello", Framing::UntilClose), Ok("hello".into()));
        assert_eq!(
            read(b"hell", Framing::Length(5)),
            Err(ErrorKind::UnexpectedEof)
        );
    }

    #[test]
    fn chunks_are_decoded_up_to_the_last_one() {
        for source in [
            "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            "b\r\nhello world\r\n0\r\n\r\n",
            "B;name=value\r\nhello world\r\n000\r\nX-Checksum: 1\r\n\r\nGET /",
        ] {
            assert_eq!(
                read(source.as_bytes(), Framing::Chunked),
                Ok("hello world".into()),
                "{source:?}"
            );
        }
    }

    #[test]
    fn broken_chunks_are_errors() {
        let endless = "5;".to_string() + &"x".repeat(10_000);
        for (source, kind) in [
            ("", ErrorKind::UnexpectedEof),
            ("5\r\nhel", ErrorKind::UnexpectedEof),
            ("5\r\nhello\r\n", ErrorKind::UnexpectedEof),
            ("5\r\nhello\r\n0\r\n", ErrorKind::UnexpectedEof),
            ("\r\n", ErrorKind::InvalidData),
            ("x\r\nhello\r\n", ErrorKind::InvalidData),
            ("-5\r\nhello\r\n", ErrorKind::InvalidData),
            ("5\nhello\r\n0\r\n\r\n", ErrorKind::InvalidData),
            ("4\r\nhello\r\n0\r\n\r\n", ErrorKind::InvalidData),
            ("ffffffffffffffffff\r\n", ErrorKind::InvalidData),
            (&endless, ErrorKind::InvalidData),
        ] {
            assert_eq!(
                read(source.as_bytes(), Framing::Chunked),
                Err(kind),
                "{source:?}"
            );
        }
    }

    fn secret(real_value: &str) -> SecretBinding {
        SecretBinding::new_unchecked(
            "ph".to_string(),
            real_value.to_string(),
            vec!["api.example".to_string()],
        )
    }

    /// Send `pieces` to the server at `hostname`, each one read on its own.
    /// Returns what the server got.
    fn upload(
        pieces: [&str; 2],
        framing: Framing,
        hostname: &str,
    ) -> (String, Result<(), SendError>) {
        let source = pieces[0].as_bytes().chain(pieces[1].as_bytes());
        let mut server = Vec::new();
        let result = send_to_server(
            BodyReader::new(source, framing),
            &mut server,
            hostname,
            &[secret("REALVALUE")],
        );
        (String::from_utf8(server).unwrap(), result)
    }

    #[test]
    fn a_body_arrives_whole_with_the_same_framing() {
        let (server, result) = upload(["hello ", "world"], Framing::Length(11), "other.example");
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(server, "hello world");

        let (server, result) = upload(
            ["6\r\nhello \r\n", "5\r\nworld\r\n0\r\n\r\n"],
            Framing::Chunked,
            "other.example",
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            read(server.as_bytes(), Framing::Chunked),
            Ok("hello world".into()),
            "{server:?}"
        );
    }

    /// The chunks also hide the value from a search through the raw bytes.
    #[test]
    fn a_secret_in_two_pieces_never_reaches_another_host() {
        for (pieces, framing) in [
            (["t=REALV", "ALUE&x=1"], Framing::Length(15)),
            (
                ["7\r\nt=REALV\r\n", "8\r\nALUE&x=1\r\n0\r\n\r\n"],
                Framing::Chunked,
            ),
        ] {
            let (server, result) = upload(pieces, framing, "other.example");
            assert!(
                matches!(result, Err(SendError::MisdirectedSecret)),
                "{result:?}"
            );
            assert!(!server.contains("REAL"), "{server:?}");

            let (_, result) = upload(pieces, framing, "api.example");
            assert!(result.is_ok(), "{result:?}");
        }
    }

    #[test]
    fn a_response_that_breaks_off_arrives_up_to_there() {
        for source in ["5\r\nhello", "5\r\nhello\r\n", "5\r\nhello\r\n3\r\n"] {
            let mut guest = Vec::new();
            let body = BodyReader::new(source.as_bytes(), Framing::Chunked);
            let error = send_to_guest(body, &mut guest, "api.example", &[]).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{source:?}");
            assert_eq!(String::from_utf8_lossy(&guest), "5\r\nhello\r\n");
        }
    }

    /// The body keeps its length, because the guest has `Content-Length`
    /// already.
    #[test]
    fn secrets_in_a_response_are_masked() {
        let none: &[&str] = &[];
        for (pieces, secrets, expected) in [
            (["a SECRET123", " b"], &["SECRET123"][..], "a ********* b"),
            (["a SECR", "ET123 b"], &["SECRET123"], "a ********* b"),
            (["a", " TOKEN"], &["TOKEN"], "a *****"),
            (["ALPHA and ", "BETA"], &["ALPHA", "BETA"], "***** and ****"),
            (["hello ", "world"], none, "hello world"),
        ] {
            let secrets: Vec<SecretBinding> = secrets.iter().map(|value| secret(value)).collect();
            let chunks = pieces.map(|piece| format!("{:x}\r\n{piece}\r\n", piece.len()));
            let chunked = format!("{}{}0\r\n\r\n", chunks[0], chunks[1]);
            let plain = pieces[0].as_bytes().chain(pieces[1].as_bytes());

            let mut guest = Vec::new();
            let body = BodyReader::new(plain, Framing::UntilClose);
            send_to_guest(body, &mut guest, "api.example", &secrets).unwrap();
            assert_eq!(String::from_utf8_lossy(&guest), expected);

            let mut guest = Vec::new();
            let body = BodyReader::new(chunked.as_bytes(), Framing::Chunked);
            send_to_guest(body, &mut guest, "api.example", &secrets).unwrap();
            assert_eq!(read(&guest, Framing::Chunked), Ok(expected.to_string()));
        }
    }
}
