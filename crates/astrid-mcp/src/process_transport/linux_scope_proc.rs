//! Byte-level parsing for Linux procfs process identity fields.

use std::io;

pub(super) fn start_ticks(stat: &[u8], expected_pid: u32) -> io::Result<u64> {
    // comm is parenthesized, may contain closing parentheses or newlines,
    // and is not necessarily UTF-8. Numeric fields follow its last ')'.
    let open = stat
        .iter()
        .position(|byte| *byte == b'(')
        .ok_or_else(invalid)?;
    let close = stat
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or_else(invalid)?;
    let prefix = stat.get(..open).ok_or_else(invalid)?.trim_ascii();
    let suffix = stat.get(close + 1..).ok_or_else(invalid)?;
    if open >= close || parse_number::<u32>(prefix)? != expected_pid {
        return Err(invalid());
    }
    // The suffix begins with field 3 (state). starttime is field 22.
    parse_number(
        suffix
            .split(|b| b.is_ascii_whitespace())
            .filter(|field| !field.is_empty())
            .nth(19)
            .ok_or_else(invalid)?,
    )
}

pub(super) fn has_namespace_pids(status: &[u8], expected: &[u32]) -> bool {
    let Some(ids) = field(status, b"NSpid:") else {
        return false;
    };
    let mut actual = ids
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|word| !word.is_empty());
    expected.iter().all(|pid| {
        actual
            .next()
            .is_some_and(|word| parse_number::<u32>(word).is_ok_and(|n| n == *pid))
    }) && actual.next().is_none()
}

pub(super) fn parent_pid(status: &[u8]) -> io::Result<u32> {
    parse_number(field(status, b"PPid:").ok_or_else(invalid)?.trim_ascii())
}

fn field<'a>(status: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    status
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(prefix))
}

fn parse_number<N: std::str::FromStr>(word: &[u8]) -> io::Result<N> {
    if word.is_empty() || !word.iter().all(u8::is_ascii_digit) {
        return Err(invalid());
    }
    std::str::from_utf8(word)
        .map_err(|_| invalid())?
        .parse()
        .map_err(|_| invalid())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed procfs process identity",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starttime_is_after_the_complete_arbitrary_comm_field() {
        let mut stat = b"314 (name) with\n \xff)) S".to_vec();
        for field in 4..22 {
            stat.extend(format!(" {field}").bytes());
        }
        stat.extend(b" 8001 23 24");
        assert_eq!(start_ticks(&stat, 314).unwrap(), 8001);
        assert!(start_ticks(&stat, 315).is_err());
        assert!(start_ticks(b"314 (truncated) S 1", 314).is_err());
    }

    #[test]
    fn requires_the_exact_namespace_pid_chain() {
        let status = b"Name:\tname\nPPid:\t20\nNSpid:\t314\t1\n";
        assert_eq!(parent_pid(status).unwrap(), 20);
        assert!(has_namespace_pids(status, &[314, 1]));
        assert!(!has_namespace_pids(status, &[314]));
        assert!(!has_namespace_pids(status, &[314, 2]));
        assert!(!has_namespace_pids(b"NSpid:\t314\t+1", &[314, 1]));
    }
}
