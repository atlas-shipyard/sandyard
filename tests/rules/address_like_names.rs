//! Server names that some program could read as an address. The rules refuse each of them,
//! and the filter must refuse each of them too. Both tests use this one table.

pub const ADDRESS_LIKE_NAMES: &[&str] = &[
    // The usual form, and numbers that are no valid address.
    "127.0.0.1",
    "127.0.0.1.",
    "8.8.8.8",
    "169.254.169.254",
    "999.999.999.999",
    "1.2.3.4.5",
    // Fewer than four parts.
    "0",
    "127.1",
    "127.0.1",
    "2130706433",
    "2130706433.",
    // Octal.
    "0177.0.0.1",
    "017700000001",
    "0o177.0.0.1",
    // Hexadecimal, in small and capital letters.
    "0x7f.1",
    "0X7F.1",
    "0x7f.1.",
    "0x7f000001",
    "0x7f.0x0.0x0.0x1",
    "127.0.0.0x1",
    // An empty hexadecimal number. Programs that follow the web's URL rules read it as 0.
    "0x",
    "0X",
    "0x.",
    "127.0x",
    "0X7F.0X",
    "0x7f.0x.0x.0x",
    // Readers that stop at the first character that does not fit.
    "127.0.0.1a",
    "127.0.0.0xg",
    // A name with a number at the end is read as a broken address.
    "example.123",
    "example.0x",
    "example.0x1",
];
